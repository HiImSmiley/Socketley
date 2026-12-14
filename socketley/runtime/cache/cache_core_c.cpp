// The connection and the server's guard as Redis 8.12.2 answers them: CLIENT with every subcommand, AUTH and HELLO
// against ACL users, ACL with its rule language enforced on every command, CLIENT PAUSE and CLIENT REPLY; FUNCTION,
// FCALL, FCALL_RO, EVAL_RO, EVALSHA_RO and SCRIPT's subcommands on the cache's own Lua; HOTKEYS; BACKUP; CLUSTER's
// remaining subcommands.  What is not used costs the hot path nothing: the gate is one flag in the hooks the
// per-command path already tests.
#include "cache_instance.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_core_c_rules.h"
#include "resp_command_table.h"
#include "resp3.h"
#ifndef SOCKETLEY_NO_LUA
#include "cache_script.h"
#endif

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <set>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/resource.h>
#include <sys/socket.h>

#include "../../shared/loop/turn_clock.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/glob_match.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/wall_clock.h"

// The converter cache_server.cpp keeps: one RESP3 element made RESP2, its end returned.
size_t resp3_down(std::string_view in, size_t at, std::string& out);

namespace
{

// ─── Redis's command table, read for ACL ───────────────────────────────────

// Redis's ACL categories in its own order, the modules' after them as Redis 8.12.2 registers them.
constexpr std::string_view cat_names[] = {
    "keyspace", "read", "write", "set", "sortedset", "list", "hash", "string", "array", "bitmap", "hyperloglog",
    "geo", "stream", "pubsub", "admin", "fast", "slow", "blocking", "dangerous", "connection", "transaction",
    "scripting", "search", "json", "timeseries", "bloom", "cuckoo", "cms", "topk", "tdigest"};
constexpr int cat_count = static_cast<int>(std::size(cat_names));

int cat_of(std::string_view name)
{
    for (int i = 0; i < cat_count; ++i)
        if (ieq(name, cat_names[i])) return i;
    return -1;
}

// The end of the RESP3 element at `at`.
size_t skip_el(std::string_view s, size_t at)
{
    if (at >= s.size()) return s.size();
    const size_t crlf = s.find("\r\n", at);
    if (crlf == std::string_view::npos) return s.size();
    const char t = s[at];
    const int64_t n = std::atoll(std::string(s.substr(at + 1, crlf - at - 1)).c_str());
    size_t p = crlf + 2;
    switch (t)
    {
        case '$': case '=': case '!':
            return n < 0 ? p : p + static_cast<size_t>(n) + 2;
        case '*': case '~': case '>':
            for (int64_t i = 0; i < n; ++i) p = skip_el(s, p);
            return p;
        case '%': case '|':
            for (int64_t i = 0; i < 2 * n; ++i) p = skip_el(s, p);
            return p;
        default:
            return p;
    }
}

// The count of the aggregate at `at`, its first element's offset in `first`.
int64_t agg_count(std::string_view s, size_t at, size_t& first)
{
    const size_t crlf = s.find("\r\n", at);
    first = crlf + 2;
    return std::atoll(std::string(s.substr(at + 1, crlf - at - 1)).c_str());
}

std::string_view line_at(std::string_view s, size_t at)
{
    const size_t crlf = s.find("\r\n", at);
    if (s[at] == '$')
    {
        const int64_t n = std::atoll(std::string(s.substr(at + 1, crlf - at - 1)).c_str());
        return s.substr(crlf + 2, static_cast<size_t>(n));
    }
    return s.substr(at + 1, crlf - at - 1);
}

enum : uint32_t
{
    mf_write = 1, mf_readonly = 2, mf_admin = 4, mf_noscript = 8, mf_no_auth = 16, mf_may_replicate = 32,
    mf_denyoom = 64, mf_stale = 128, mf_loading = 256, mf_no_multi = 512, mf_allow_busy = 1024, mf_fast = 2048,
    mf_blocking = 4096
};

// One command or subcommand of Redis's table, by its index there.
struct cmd_meta
{
    const resp_command_info* info{nullptr};
    std::string full;      // as Redis names it in ACL replies: FT.SEARCH, client|list
    uint32_t cats{0};
    uint32_t flags{0};
    int parent{-1};
    std::vector<int> subs;
};

uint32_t flags_of(std::string_view f)
{
    uint32_t r = 0;
    for (std::string_view s = f; !s.empty();)
    {
        const size_t sp = s.find(' ');
        const std::string_view w = s.substr(0, sp);
        if (w == "write") r |= mf_write;
        else if (w == "readonly") r |= mf_readonly;
        else if (w == "admin") r |= mf_admin;
        else if (w == "noscript") r |= mf_noscript;
        else if (w == "no_auth") r |= mf_no_auth;
        else if (w == "may_replicate") r |= mf_may_replicate;
        else if (w == "denyoom") r |= mf_denyoom;
        else if (w == "stale") r |= mf_stale;
        else if (w == "loading") r |= mf_loading;
        else if (w == "no_multi") r |= mf_no_multi;
        else if (w == "allow_busy") r |= mf_allow_busy;
        else if (w == "fast") r |= mf_fast;
        else if (w == "blocking") r |= mf_blocking;
        s = sp == std::string_view::npos ? std::string_view{} : s.substr(sp + 1);
    }
    return r;
}

uint32_t cats_at(std::string_view s, size_t at)
{
    size_t p = 0;
    const int64_t n = agg_count(s, at, p);
    uint32_t r = 0;
    for (int64_t i = 0; i < n; ++i)
    {
        std::string_view c = line_at(s, p);
        if (!c.empty() && c[0] == '@') c.remove_prefix(1);
        if (const int b = cat_of(c); b >= 0) r |= 1u << b;
        p = skip_el(s, p);
    }
    return r;
}

constexpr size_t table_n = std::size(resp_command_table);

const std::vector<cmd_meta>& metas()
{
    static const std::vector<cmd_meta> m = [] {
        std::vector<cmd_meta> v(table_n);
        for (size_t i = 0; i < table_n; ++i)
        {
            v[i].info = &resp_command_table[i];
            v[i].full = std::string(resp_command_table[i].name);
            v[i].flags = flags_of(resp_command_table[i].flags);
            // Redis hides this flag from COMMAND INFO, so the table has it from Redis's command docs instead.
            const std::string_view n = resp_command_table[i].name;
            if (n == "pfcount" || n == "publish" || n == "spublish") v[i].flags |= mf_may_replicate;
        }
        for (size_t i = 0; i < table_n; ++i)
        {
            const std::string_view s = resp_command_table[i].info3;
            if (s.empty()) continue;
            size_t p = 0;
            agg_count(s, 0, p);
            v[i].full = std::string(line_at(s, p));
            size_t el = p;
            for (int k = 0; k < 6; ++k) el = skip_el(s, el);
            v[i].cats = cats_at(s, el);
            for (int k = 6; k < 9; ++k) el = skip_el(s, el);
            size_t sp = 0;
            const int64_t ns = el < s.size() ? agg_count(s, el, sp) : 0;
            for (int64_t j = 0; j < ns; ++j)
            {
                size_t q = 0;
                agg_count(s, sp, q);
                const std::string_view name = line_at(s, q);
                size_t ce = q;
                for (int k = 0; k < 6; ++k) ce = skip_el(s, ce);
                if (const resp_command_info* sub = cache_command_info(name))
                {
                    const int si = static_cast<int>(sub - resp_command_table);
                    v[si].full = std::string(name);
                    v[si].cats = cats_at(s, ce);
                    v[si].parent = static_cast<int>(i);
                    v[i].subs.push_back(si);
                }
                sp = skip_el(s, sp);
            }
        }
        return v;
    }();
    return m;
}

int meta_of(std::string_view name)
{
    const resp_command_info* i = cache_command_info(name);
    return i ? static_cast<int>(i - resp_command_table) : -1;
}

// The command a call names: a container's subcommand when it has one, -1 for an unknown command or subcommand.
int resolve(const std::string_view* a, int n)
{
    const int top = meta_of(a[0]);
    if (top < 0) return -1;
    const cmd_meta& m = metas()[static_cast<size_t>(top)];
    if (m.subs.empty()) return top;
    if (n < 2) return top;
    std::string name(m.info->name);
    name += '|';
    name += lower(a[1]);
    return meta_of(name);
}

bool arity_fits(int idx, int n)
{
    const int32_t ar = metas()[static_cast<size_t>(idx)].info->arity;
    return ar >= 0 ? n == ar : n >= -ar;
}

// ─── ACL ───────────────────────────────────────────────────────────────────

enum : uint8_t { kp_read = 1, kp_write = 2, kp_all = 3 };
enum : uint8_t { uf_on = 1, uf_off = 2, uf_nopass = 4, uf_skip_sanitize = 8, uf_sanitize = 16 };

struct acl_sel
{
    std::vector<uint64_t> bits;
    bool allkeys{false}, allchannels{false}, allcmds{false};
    std::vector<std::pair<std::string, uint8_t>> keys;
    std::vector<std::string> channels;
    std::string rules;
    std::map<int, std::vector<std::string>> firstargs;

    acl_sel() : bits((table_n + 1 + 63) / 64, 0) {}
    bool bit(size_t i) const { return (bits[i / 64] >> (i % 64)) & 1; }
    void set_bit(size_t i, bool v)
    {
        if (v) bits[i / 64] |= uint64_t{1} << (i % 64);
        else { bits[i / 64] &= ~(uint64_t{1} << (i % 64)); allcmds = false; }
    }
    bool future() const { return bit(table_n); }
};

struct acl_user
{
    std::string name;
    uint8_t flags{uf_off | uf_sanitize};
    std::vector<std::string> passwords;
    std::vector<acl_sel> sels{acl_sel{}};
};

std::string sha256_hex(std::string_view in)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_Digest(in.data(), in.size(), md, &len, EVP_sha256(), nullptr);
    static const char hx[] = "0123456789abcdef";
    std::string out;
    for (unsigned i = 0; i < len; ++i) { out += hx[md[i] >> 4]; out += hx[md[i] & 15]; }
    return out;
}

bool has_space(std::string_view s)
{
    for (char c : s)
        if (std::isspace(static_cast<unsigned char>(c)) || c == 0) return true;
    return false;
}

enum acl_err { ae_ok, ae_noent, ae_inval, ae_exist, ae_isdir, ae_nodev, ae_badmsg, ae_child };

const char* acl_err_text(acl_err e)
{
    switch (e)
    {
        case ae_noent: return "Unknown command or category name in ACL";
        case ae_inval: return "Syntax error";
        case ae_exist:
            return "Adding a pattern after the * pattern (or the 'allkeys' flag) is not valid and does not have any "
                   "effect. Try 'resetkeys' to start with an empty list of patterns";
        case ae_isdir:
            return "Adding a pattern after the * pattern (or the 'allchannels' flag) is not valid and does not have "
                   "any effect. Try 'resetchannels' to start with an empty list of channels";
        case ae_nodev: return "The password you are trying to remove from the user does not exist";
        case ae_badmsg:
            return "The password hash must be exactly 64 characters and contain only lowercase hexadecimal characters";
        case ae_child: return "Allowing first-arg of a subcommand is not supported";
        default: return "Wrong format";
    }
}

// A command and, for a container, its subcommands allowed or not.
void change_perm(acl_sel& s, int idx, bool allow)
{
    s.set_bit(static_cast<size_t>(idx), allow);
    s.firstargs.erase(idx);
    for (int sub : metas()[static_cast<size_t>(idx)].subs) s.set_bit(static_cast<size_t>(sub), allow);
}

// The rule kept in the selector's ordered list, any earlier one of the same command (or its subcommands) dropped.
void update_rules(acl_sel& s, std::string_view rule, bool allow)
{
    const std::string nr = lower(rule);
    std::string out;
    for (std::string_view r = s.rules; !r.empty();)
    {
        const size_t sp = r.find(' ');
        const std::string_view one = r.substr(0, sp);
        r = sp == std::string_view::npos ? std::string_view{} : r.substr(sp + 1);
        const std::string_view body = one.substr(1);
        const bool same = body == nr || (body.size() > nr.size() && body.substr(0, nr.size()) == nr &&
                                         body[nr.size()] == '|');
        if (same) continue;
        if (!out.empty()) out += ' ';
        out.append(one);
    }
    if (!out.empty()) out += ' ';
    out += allow ? '+' : '-';
    out += nr;
    s.rules = std::move(out);
}

acl_err set_sel(acl_sel& s, std::string_view op);

acl_err set_category(acl_sel& s, std::string_view cat, bool allow)
{
    const int b = cat_of(cat.substr(1));
    if (b < 0) return ae_noent;
    update_rules(s, cat, allow);
    const auto& m = metas();
    for (size_t i = 0; i < m.size(); ++i)
        if (m[i].cats & (1u << b))
        {
            s.set_bit(i, allow);
            s.firstargs.erase(static_cast<int>(i));
            for (int sub : m[i].subs) s.set_bit(static_cast<size_t>(sub), allow);
        }
    return ae_ok;
}

acl_err set_sel(acl_sel& s, std::string_view op)
{
    if (ieq(op, "allkeys") || op == "~*")
    {
        s.allkeys = true;
        s.keys.clear();
    }
    else if (ieq(op, "resetkeys"))
    {
        s.allkeys = false;
        s.keys.clear();
    }
    else if (ieq(op, "allchannels") || op == "&*")
    {
        s.allchannels = true;
        s.channels.clear();
    }
    else if (ieq(op, "resetchannels"))
    {
        s.allchannels = false;
        s.channels.clear();
    }
    else if (ieq(op, "allcommands") || ieq(op, "+@all"))
    {
        std::fill(s.bits.begin(), s.bits.end(), ~uint64_t{0});
        s.allcmds = true;
        s.rules.clear();
        s.firstargs.clear();
    }
    else if (ieq(op, "nocommands") || ieq(op, "-@all"))
    {
        std::fill(s.bits.begin(), s.bits.end(), 0);
        s.allcmds = false;
        s.rules.clear();
        s.firstargs.clear();
    }
    else if (!op.empty() && (op[0] == '~' || op[0] == '%'))
    {
        if (s.allkeys) return ae_exist;
        uint8_t fl = 0;
        size_t off = 1;
        if (op[0] == '%')
        {
            bool ok = true;
            for (; off < op.size(); ++off)
            {
                const char c = static_cast<char>(std::toupper(static_cast<unsigned char>(op[off])));
                if (c == 'R' && !(fl & kp_read)) fl |= kp_read;
                else if (c == 'W' && !(fl & kp_write)) fl |= kp_write;
                else if (op[off] == '~') { ++off; break; }
                else { ok = false; break; }
            }
            if (!fl || !ok) return ae_inval;
        }
        else fl = kp_all;
        const std::string_view pat = op.substr(std::min(off, op.size()));
        if (has_space(pat)) return ae_inval;
        auto it = std::find_if(s.keys.begin(), s.keys.end(), [&](const auto& k) { return k.first == pat; });
        if (it == s.keys.end()) s.keys.emplace_back(std::string(pat), fl);
        else it->second |= fl;
        s.allkeys = false;
    }
    else if (!op.empty() && op[0] == '&')
    {
        if (s.allchannels) return ae_isdir;
        const std::string_view pat = op.substr(1);
        if (has_space(pat)) return ae_inval;
        if (std::find(s.channels.begin(), s.channels.end(), pat) == s.channels.end())
            s.channels.emplace_back(pat);
        s.allchannels = false;
    }
    else if (op.size() >= 2 && op[0] == '+' && op[1] != '@')
    {
        const std::string_view body = op.substr(1);
        const size_t bar = body.rfind('|');
        if (bar == std::string_view::npos)
        {
            const int idx = meta_of(body);
            if (idx < 0) return ae_noent;
            change_perm(s, idx, true);
            update_rules(s, metas()[static_cast<size_t>(idx)].full, true);
        }
        else
        {
            const int idx = meta_of(body.substr(0, bar));
            if (idx < 0) return ae_noent;
            if (metas()[static_cast<size_t>(idx)].parent >= 0) return ae_child;
            const std::string_view sub = body.substr(bar + 1);
            if (sub.empty()) return ae_inval;
            if (!metas()[static_cast<size_t>(idx)].subs.empty())
            {
                const int si = meta_of(body);
                if (si < 0) return ae_noent;
                change_perm(s, si, true);
            }
            else
            {
                auto& fa = s.firstargs[idx];
                if (std::none_of(fa.begin(), fa.end(), [&](const std::string& x) { return ieq(x, lower(sub)); }))
                    fa.emplace_back(sub);
            }
            update_rules(s, body, true);
        }
    }
    else if (op.size() >= 2 && op[0] == '-' && op[1] != '@')
    {
        const int idx = meta_of(op.substr(1));
        if (idx < 0) return ae_noent;
        change_perm(s, idx, false);
        update_rules(s, metas()[static_cast<size_t>(idx)].full, false);
    }
    else if (op.size() >= 2 && (op[0] == '+' || op[0] == '-') && op[1] == '@')
    {
        return set_category(s, op.substr(1), op[0] == '+');
    }
    else
        return ae_inval;
    return ae_ok;
}

bool hash_ok(std::string_view h)
{
    if (h.size() != 64) return false;
    for (char c : h)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

// Splits a selector's "(...)" text into its rules, as Redis's sdssplitargs reads them.
std::vector<std::string> split_args(std::string_view s)
{
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size())
    {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i >= s.size()) break;
        std::string cur;
        if (s[i] == '"' || s[i] == '\'')
        {
            const char q = s[i++];
            while (i < s.size() && s[i] != q)
            {
                if (q == '"' && s[i] == '\\' && i + 1 < s.size()) ++i;
                cur += s[i++];
            }
            ++i;
        }
        else
            while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) cur += s[i++];
        out.push_back(std::move(cur));
    }
    return out;
}

acl_err set_user(acl_user& u, std::string_view op)
{
    if (op.empty()) return ae_ok;
    if (ieq(op, "on")) u.flags = static_cast<uint8_t>((u.flags | uf_on) & ~uf_off);
    else if (ieq(op, "off")) u.flags = static_cast<uint8_t>((u.flags | uf_off) & ~uf_on);
    else if (ieq(op, "skip-sanitize-payload"))
        u.flags = static_cast<uint8_t>((u.flags | uf_skip_sanitize) & ~uf_sanitize);
    else if (ieq(op, "sanitize-payload"))
        u.flags = static_cast<uint8_t>((u.flags | uf_sanitize) & ~uf_skip_sanitize);
    else if (ieq(op, "nopass"))
    {
        u.flags |= uf_nopass;
        u.passwords.clear();
    }
    else if (ieq(op, "resetpass"))
    {
        u.flags &= static_cast<uint8_t>(~uf_nopass);
        u.passwords.clear();
    }
    else if (op[0] == '>' || op[0] == '#')
    {
        std::string h;
        if (op[0] == '>') h = sha256_hex(op.substr(1));
        else
        {
            if (!hash_ok(op.substr(1))) return ae_badmsg;
            h = std::string(op.substr(1));
        }
        if (std::find(u.passwords.begin(), u.passwords.end(), h) == u.passwords.end()) u.passwords.push_back(h);
        u.flags &= static_cast<uint8_t>(~uf_nopass);
    }
    else if (op[0] == '<' || op[0] == '!')
    {
        std::string h;
        if (op[0] == '<') h = sha256_hex(op.substr(1));
        else
        {
            if (!hash_ok(op.substr(1))) return ae_badmsg;
            h = std::string(op.substr(1));
        }
        auto it = std::find(u.passwords.begin(), u.passwords.end(), h);
        if (it == u.passwords.end()) return ae_nodev;
        u.passwords.erase(it);
    }
    else if (op[0] == '(' && op.back() == ')')
    {
        acl_sel s;
        for (const std::string& r : split_args(op.substr(1, op.size() - 2)))
            if (const acl_err e = set_sel(s, r); e != ae_ok) return e;
        u.sels.push_back(std::move(s));
    }
    else if (ieq(op, "clearselectors"))
        u.sels.resize(1);
    else if (ieq(op, "reset"))
    {
        set_user(u, "resetpass");
        set_sel(u.sels[0], "resetkeys");
        set_sel(u.sels[0], "resetchannels");
        set_user(u, "off");
        set_user(u, "sanitize-payload");
        u.sels.resize(1);
        set_sel(u.sels[0], "-@all");
    }
    else
        return set_sel(u.sels[0], op);
    return ae_ok;
}

std::string pattern_text(const std::pair<std::string, uint8_t>& k)
{
    return (k.second == kp_all ? "~" : k.second == kp_read ? "%R~" : "%W~") + k.first;
}

std::string describe_cmds(const acl_sel& s)
{
    std::string r = s.future() ? "+@all" : "-@all";
    if (!s.rules.empty()) { r += ' '; r += s.rules; }
    return r;
}

std::string describe_sel(const acl_sel& s)
{
    std::string r;
    if (s.allkeys) r += "~* ";
    else
        for (const auto& k : s.keys) { r += pattern_text(k); r += ' '; }
    if (s.allchannels) r += "&* ";
    else
    {
        r += "resetchannels ";
        for (const auto& c : s.channels) { r += '&'; r += c; r += ' '; }
    }
    r += describe_cmds(s);
    return r;
}

std::string describe_user(const acl_user& u)
{
    std::string r;
    static constexpr std::pair<uint8_t, std::string_view> fl[] = {
        {uf_on, "on"}, {uf_off, "off"}, {uf_nopass, "nopass"}, {uf_skip_sanitize, "skip-sanitize-payload"},
        {uf_sanitize, "sanitize-payload"}};
    for (const auto& [f, n] : fl)
        if (u.flags & f) { r.append(n); r += ' '; }
    for (const auto& p : u.passwords) { r += '#'; r += p; r += ' '; }
    for (size_t i = 0; i < u.sels.size(); ++i)
    {
        if (i == 0) r += describe_sel(u.sels[0]);
        else { r += " ("; r += describe_sel(u.sels[i]); r += ')'; }
    }
    return r;
}

acl_user default_user()
{
    acl_user u;
    u.name = "default";
    set_user(u, "+@all");
    set_user(u, "~*");
    set_user(u, "&*");
    set_user(u, "on");
    set_user(u, "nopass");
    return u;
}

bool all_powerful(const acl_user& u)
{
    const acl_sel& s = u.sels[0];
    return (u.flags & uf_on) && (u.flags & uf_nopass) && s.allcmds && s.allkeys && s.allchannels;
}

enum acl_res { ar_ok = 0, ar_cmd = 1, ar_key = 2, ar_auth = 3, ar_channel = 4 };

uint8_t key_perm(std::string_view sflags)
{
    uint8_t r = 0;
    for (std::string_view s = sflags; !s.empty();)
    {
        const size_t sp = s.find(' ');
        const std::string_view w = s.substr(0, sp);
        if (w == "access") r |= kp_read;
        if (w == "insert" || w == "delete" || w == "update") r |= kp_write;
        s = sp == std::string_view::npos ? std::string_view{} : s.substr(sp + 1);
    }
    return r;
}

bool key_allowed(const acl_sel& s, std::string_view key, uint8_t need)
{
    if (s.allkeys) return true;
    for (const auto& [pat, fl] : s.keys)
        if ((fl & need) == need && socketley::glob_match(pat, key)) return true;
    return false;
}

bool channel_allowed(const acl_sel& s, std::string_view ch, bool pattern)
{
    if (s.allchannels) return true;
    for (const auto& p : s.channels)
        if (pattern ? p == ch : socketley::glob_match(p, ch)) return true;
    return false;
}

// The channels a command names and whether as patterns: PUBLISH and SPUBLISH their first, the subscribes all theirs.
void channels_of(int idx, int n, std::vector<std::pair<int, bool>>& out)
{
    const std::string_view name = metas()[static_cast<size_t>(idx)].info->name;
    if ((name == "publish" || name == "spublish") && n >= 2) out.emplace_back(1, false);
    else if (name == "subscribe" || name == "ssubscribe")
        for (int i = 1; i < n; ++i) out.emplace_back(i, false);
    else if (name == "psubscribe")
        for (int i = 1; i < n; ++i) out.emplace_back(i, true);
}

int sel_check(const acl_sel& s, int idx, const std::string_view* a, int n, int& errpos,
              std::vector<std::string_view>& keys, std::vector<const resp_key_spec*>& specs, bool& keys_done)
{
    const cmd_meta& m = metas()[static_cast<size_t>(idx)];
    if (!s.allcmds && !(m.flags & mf_no_auth) && !s.bit(static_cast<size_t>(idx)))
    {
        auto fa = s.firstargs.find(idx);
        if (n < 2 || fa == s.firstargs.end()) return ar_cmd;
        const std::string_view arg = a[m.parent >= 0 ? 2 : 1];
        if (std::none_of(fa->second.begin(), fa->second.end(),
                         [&](const std::string& x) { return ieq(arg, lower(x)); }))
            return ar_cmd;
    }
    if (!s.allkeys)
    {
        if (!keys_done)
        {
            cache_spec_keys(a, n, keys, false, &specs);
            keys_done = true;
        }
        for (size_t i = 0; i < keys.size(); ++i)
        {
            const uint8_t need = specs[i] ? key_perm(specs[i]->sflags) : uint8_t{kp_all};
            if (!key_allowed(s, keys[i], need ? need : uint8_t{kp_all}))
            {
                errpos = static_cast<int>(keys[i].data() - a[0].data());
                for (int j = 0; j < n; ++j)
                    if (a[j].data() == keys[i].data()) errpos = j;
                return ar_key;
            }
        }
    }
    if (!s.allchannels)
    {
        std::vector<std::pair<int, bool>> ch;
        channels_of(idx, n, ch);
        for (const auto& [pos, pat] : ch)
            if (!channel_allowed(s, a[pos], pat))
            {
                errpos = pos;
                return ar_channel;
            }
    }
    return ar_ok;
}

// Whether `u` may run the command at `idx` with these arguments: ar_ok, or why not and the argument at fault.
int user_check(const acl_user& u, int idx, const std::string_view* a, int n, int& errpos)
{
    const acl_sel& root = u.sels[0];
    if (root.allcmds && root.allkeys && root.allchannels) return ar_ok;
    int relevant = ar_cmd, last = 0;
    std::vector<std::string_view> keys;
    std::vector<const resp_key_spec*> specs;
    bool keys_done = false;
    for (const acl_sel& s : u.sels)
    {
        int pos = 0;
        const int r = sel_check(s, idx, a, n, pos, keys, specs, keys_done);
        if (r == ar_ok) return ar_ok;
        if (r > relevant || (r == relevant && pos > last))
        {
            relevant = r;
            last = pos;
        }
    }
    errpos = last;
    return relevant;
}

std::string acl_error(int r, const acl_user& u, int idx, std::string_view val, bool verbose)
{
    switch (r)
    {
        case ar_cmd:
            return "User " + u.name + " has no permissions to run the '" + metas()[static_cast<size_t>(idx)].full +
                   "' command";
        case ar_key:
            return verbose ? "User " + u.name + " has no permissions to access the '" + std::string(val) + "' key"
                           : std::string("No permissions to access a key");
        default:
            return verbose ? "User " + u.name + " has no permissions to access the '" + std::string(val) +
                                 "' channel"
                           : std::string("No permissions to access a channel");
    }
}

struct acl_log_entry
{
    uint64_t count{1};
    int reason{0};
    std::string context, object, user, cinfo;
    int64_t created_ms{0}, updated_ms{0};
    uint64_t id{0};
};

// ─── the state ─────────────────────────────────────────────────────────────

#ifndef SOCKETLEY_NO_LUA
// A library as FUNCTION LOAD took it: its name as given, its code, its functions.
struct fn_lib
{
    std::string name, code;
    std::vector<socketley::cache_script_engine::function_reg> fns;
};
#endif

enum : uint8_t { cf_no_evict = 1, cf_no_touch = 2, cf_reply_off = 4, cf_skip_this = 16,
                 cf_noauth = 32 };

enum : uint32_t
{
    sf_no_writes = 1, sf_allow_oom = 2, sf_allow_stale = 4, sf_no_cluster = 8, sf_allow_cross_slot = 16,
    sf_compat = 32
};

struct core_state
{
    std::map<std::string, acl_user> users{{"default", default_user()}};
    std::deque<acl_log_entry> acl_log;
    uint64_t acl_log_next{0};
    size_t acl_log_max{128};
    uint64_t auth_failures{0}, denied_cmd{0}, denied_key{0}, denied_channel{0};
    bool acl_on{false};

    // CLIENT PAUSE: until when (wall ms) and whether everything or only writes, the parked commands by sequence.
    int64_t pause_until{0};
    bool pause_all{false};
    std::set<uint64_t> paused;
    // Connections whose replies are off or skipped.
    std::set<int> quiet;

    // HOTKEYS: whether a session's results are held, its settings, its totals and the process's CPU when it began.
    bool hot_session{false};
    int64_t hot_sample{1}, hot_duration_ms{0}, hot_stopped_ms{0};
    uint64_t hot_all_us{0}, hot_all_net{0};
    int64_t ru_user0{0}, ru_sys0{0}, ru_user1{0}, ru_sys1{0};

    // BACKUP: idle, incrementing (the base written) or sealed, when it began and ended, and the files it holds.
    std::string backup_state{"idle"};
    int64_t backup_start{0}, backup_end{0};
    std::vector<std::string> backup_files;

#ifndef SOCKETLEY_NO_LUA
    // The libraries by name, their functions by lower-case name; `gen` the store's load they reflect.
    std::map<std::string, fn_lib> libs;
    std::map<std::string, std::pair<std::string, size_t>> fns;
    uint64_t fn_gen{0};
    // The script running now: whether it may write, and EVAL_RO's word for the EVAL it runs next.
    bool running{false}, run_ro{false}, ro_next{false};
#endif
};

}   // namespace

// ─── the friend ────────────────────────────────────────────────────────────

struct core_c
{
    static core_state& cs(cache_instance& ci)
    {
        ext_state& x = ci.xs();
        if (!x.core_c) x.core_c = std::make_shared<core_state>();
        return *static_cast<core_state*>(x.core_c.get());
    }
    static core_state* cs_if(cache_instance& ci)
    {
        return ci.m_xs && ci.m_xs->core_c ? static_cast<core_state*>(ci.m_xs->core_c.get()) : nullptr;
    }

    static int64_t wall_ms() { return socketley::wall::now_ms(); }

    // Whether the gate runs before every command, and the hooks with it.
    static void regate(cache_instance& ci)
    {
        core_state& s = cs(ci);
        const acl_user& d = s.users.at("default");
        s.acl_on = s.users.size() > 1 || !all_powerful(d);
        ext_state& x = ci.xs();
        x.gate = s.acl_on || s.pause_until > 0 || !s.quiet.empty();
        x.script_check = s.acl_on;
        ci.ext_hooks_update();
    }

    static const acl_user* user_of(cache_instance& ci, const client_connection* c)
    {
        core_state* s = cs_if(ci);
        if (!s) return nullptr;
        auto it = s->users.find(c->cl_meta ? c->cl_meta->user : std::string("default"));
        return it == s->users.end() ? nullptr : &it->second;
    }

    static client_meta& meta(client_connection* c)
    {
        if (!c->cl_meta) c->cl_meta = std::make_unique<client_meta>();
        return *c->cl_meta;
    }

    static std::string_view user_name(const client_connection* c)
    {
        return c->cl_meta ? std::string_view(c->cl_meta->user) : std::string_view("default");
    }

    // ─── CLIENT LIST's line ──────────────────────────────────────────────────

    static std::string cmd_name(const client_connection* c)
    {
        if (c->cl_cmd == 0) return "NULL";
        static const std::vector<std::pair<uint32_t, int>> by_hash = [] {
            std::vector<std::pair<uint32_t, int>> v;
            for (size_t i = 0; i < table_n; ++i)
                if (resp_command_table[i].name.find('|') == std::string_view::npos)
                    v.emplace_back(fnv1a(resp_command_table[i].name), static_cast<int>(i));
            std::sort(v.begin(), v.end());
            return v;
        }();
        auto it = std::lower_bound(by_hash.begin(), by_hash.end(), std::make_pair(c->cl_cmd, INT_MIN));
        if (it == by_hash.end() || it->first != c->cl_cmd) return "NULL";
        const cmd_meta& m = metas()[static_cast<size_t>(it->second)];
        if (!m.subs.empty() && c->cl_sub != 0)
            for (int s : m.subs)
            {
                const std::string_view n = metas()[static_cast<size_t>(s)].info->name;
                if (fnv1a(n.substr(n.find('|') + 1)) == c->cl_sub) return std::string(n);
            }
        return std::string(m.info->name);
    }

    static void info_line(cache_instance& ci, client_connection* c, client_connection* self, std::string& out)
    {
        const uint64_t now = socketley::turn_clock::now_ns();
        const auto secs = [&](uint64_t t) { return t && now > t ? (now - t) / 1000000000ull : 0; };
        const size_t subs = c->sub_count ? ci.m_store.subscriptions_of(c->fd, false).size() : 0;
        const size_t psubs = c->sub_count > subs ? c->sub_count - subs : 0;
        std::string flags;
        const bool monitor = ci.m_xs && ci.m_xs->monitors.count(c->fd);
        if (monitor) flags += 'O';
        if (c->is_follower) flags += 'S';
        if (c->sub_count) flags += 'P';
        if (c->in_multi) flags += 'x';
        if (c->blocked) flags += 'b';
        if (c->tracking) flags += 't';
        if (c->tr_redirect_broken) flags += 'R';
        if (c->tracking && c->tr_bcast) flags += 'B';
        if (c->watch_dirty) flags += 'd';
        if (c->quit_after_flush) flags += 'c';
        if (c->unix_peer) flags += 'U';
        if (c->cl_flags & cf_no_evict) flags += 'e';
        if (c->cl_flags & cf_no_touch) flags += 'T';
        if (flags.empty()) flags = "N";
        size_t watched = 0;
        for (const auto& w : c->watched) watched += w.size();
        const size_t qbuf = c->partial.size();
        // A client with nothing half-read holds no query buffer of its own, as Redis's shared one is not counted.
        const size_t qfree = qbuf ? c->partial.capacity() - qbuf : 0;
        const size_t obl = c->response_buf.size();
        const size_t oll = c->write_queue.size();
        const size_t omem = c->write_queue.bytes();
        const size_t rbs = std::max<size_t>(c->response_buf.capacity(), 1024);
        const size_t tot = sizeof(client_connection) + c->partial.capacity() + c->response_buf.capacity() + omem +
                           watched + c->client_name.size() + c->sub_count * 64;
        const uint64_t pend = c->cl_cmds > c->cl_mark ? c->cl_cmds - c->cl_mark : 0;
        // A command is counted once it is done: the one asking, and one a blocked client waits in, are not yet.
        const uint64_t undone = (c == self ? 1 : 0) + (c->blocked ? 1 : 0);
        const uint64_t cmds = c->cl_cmds > undone ? c->cl_cmds - undone : 0;
        char buf[160];
        out += "id=" + std::to_string(ci.client_id(c->fd));
        out += " addr=" + cache_peer_addr(c->fd, false);
        out += " laddr=" + cache_peer_addr(c->fd, true);
        out += " fd=" + std::to_string(c->fd);
        out += " name=" + c->client_name;
        std::snprintf(buf, sizeof buf, " age=%llu idle=%llu flags=",
                      static_cast<unsigned long long>(secs(c->cl_since_ns)),
                      static_cast<unsigned long long>(c == self ? 0 : secs(c->cl_last_ns)));
        out += buf;
        out += flags;
        out += " db=0 sub=" + std::to_string(subs) + " psub=" + std::to_string(psubs) + " ssub=0";
        out += " multi=" + std::to_string(c->in_multi ? static_cast<int64_t>(c->multi_queue.size()) : -1);
        out += " watch=" + std::to_string(c->watched.size());
        out += " qbuf=" + std::to_string(qbuf) + " qbuf-free=" + std::to_string(qfree);
        out += " argv-mem=" + std::to_string(c == self ? qbuf / 2 : 0);
        out += " multi-mem=" + std::to_string(c->in_multi ? c->multi_bytes : 0);
        out += " rbs=" + std::to_string(rbs) + " rbp=" + std::to_string(rbs);
        out += " obl=" + std::to_string(c == self ? 0 : obl) + " oll=" + std::to_string(oll);
        out += " omem=" + std::to_string(omem) + " omem-shared=0 omem-unshared=" + std::to_string(omem);
        out += " tot-mem=" + std::to_string(tot);
        out += " events=r cmd=" + cmd_name(c);
        out += " user=";
        out.append(user_name(c));
        out += " redir=" + std::to_string(!c->tracking ? -1 : c->tr_redirect >= 0 ? ci.client_id(c->tr_redirect) : -1);
        out += " resp=" + std::to_string(c->resp_proto);
        out += " lib-name=" + (c->cl_meta ? c->cl_meta->lib_name : std::string());
        out += " lib-ver=" + (c->cl_meta ? c->cl_meta->lib_ver : std::string());
        out += " io-thread=0";
        out += " tot-net-in=" + std::to_string(c->cl_in);
        out += " tot-net-out=" + std::to_string(c->cl_out);
        out += " tot-cmds=" + std::to_string(cmds);
        out += " read-events=" + std::to_string(c->cl_reads);
        out += " avg-pipeline-len-sum=" + std::to_string(c->cl_pipe_sum + pend);
        out += " avg-pipeline-len-cnt=" + std::to_string(c->cl_pipe_cnt + (pend ? 1 : 0));
        out += '\n';
    }

    // The connections a CLIENT command sees: this shard's clients that speak RESP and are not leaving.
    template <class F>
    static void each_client(cache_instance& ci, F&& f)
    {
        std::vector<int> fds;
        fds.reserve(ci.m_clients.size());
        for (const auto& [fd, c] : ci.m_clients)
            if (c && !c->closing && c->ho_state == client_connection::handoff::none && c->resp_mode) fds.push_back(fd);
        std::sort(fds.begin(), fds.end());
        for (int fd : fds)
            if (client_connection* c = ci.m_conn_idx[fd]) f(c);
    }

    static client_connection* by_id(cache_instance& ci, int64_t id)
    {
        const int fd = ci.client_fd(id);
        if (fd < 0) return nullptr;
        client_connection* c = ci.m_conn_idx[fd];
        return c && !c->closing && c->resp_mode ? c : nullptr;
    }

    // 0 normal, 1 replica, 2 pubsub, 3 master; -1 for an unknown name.
    static int type_of(std::string_view n)
    {
        if (ieq(n, "normal")) return 0;
        if (ieq(n, "slave") || ieq(n, "replica")) return 1;
        if (ieq(n, "pubsub")) return 2;
        if (ieq(n, "master")) return 3;
        return -1;
    }
    static int type_of(const client_connection* c) { return c->is_follower ? 1 : c->sub_count ? 2 : 0; }

    static void kill(cache_instance& ci, client_connection* c)
    {
        c->closing = true;
        ci.tls_say_close(c);
        ::shutdown(c->fd, SHUT_RD);
    }

    static void help(ext_ctx& c, std::string_view name)
    {
        const resp_command_info* i = cache_command_info(name);
        if (!i || i->help3.empty()) return c.out.err("ERR unknown command");
        if (c.out.r3) { c.out.b.append(i->help3); return; }
        size_t at = 0;
        while (at < i->help3.size()) at = resp3_down(i->help3, at, c.out.b);
    }

    static void unknown_sub(ext_ctx& c, std::string_view cmd)
    {
        std::string up(cmd);
        for (char& ch : up) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        std::string m = "ERR unknown subcommand '";
        m.append(c.n > 1 ? c.a[1] : std::string_view{});
        m += "'. Try " + up + " HELP.";
        c.out.err(m);
    }

    // Redis's arity refusal for a container's subcommand, by its table.
    static bool sub_arity(ext_ctx& c, std::string_view container)
    {
        std::string name(container);
        name += '|';
        name += lower(c.a[1]);
        const resp_command_info* i = cache_command_info(name);
        if (!i) return false;
        if (i->arity >= 0 ? c.n == i->arity : c.n >= -i->arity) return false;
        c.out.arity(name);
        return true;
    }

    // ─── CLIENT ──────────────────────────────────────────────────────────────

    static void client(ext_ctx& c)
    {
        cache_instance& ci = c.ci;
        client_connection* me = c.conn;
        const std::string_view sub = c.a[1];
        if (sub_arity(c, "client")) return;
        if (ieq(sub, "help")) return help(c, "client");
        if (ieq(sub, "id")) return c.out.integer(ci.client_id(me->fd));
        if (ieq(sub, "info"))
        {
            std::string line;
            info_line(ci, me, me, line);
            return c.out.verbatim(line);
        }
        if (ieq(sub, "list"))
        {
            std::string o;
            if (c.n == 4 && ieq(c.a[2], "type"))
            {
                const int t = type_of(c.a[3]);
                if (t < 0) return c.out.err("ERR Unknown client type '" + std::string(c.a[3]) + "'");
                each_client(ci, [&](client_connection* x) { if (type_of(x) == t) info_line(ci, x, me, o); });
            }
            else if (c.n > 3 && ieq(c.a[2], "id"))
            {
                std::vector<int64_t> ids;
                for (int i = 3; i < c.n; ++i)
                {
                    int64_t id = 0;
                    if (!pi64(c.a[i], id)) return c.out.err("ERR Invalid client ID");
                    ids.push_back(id);
                }
                for (int64_t id : ids)
                    if (client_connection* x = by_id(ci, id)) info_line(ci, x, me, o);
            }
            else if (c.n != 2)
                return c.out.syntax();
            else
                each_client(ci, [&](client_connection* x) { info_line(ci, x, me, o); });
            return c.out.verbatim(o);
        }
        if (ieq(sub, "reply"))
        {
            core_state& s = cs(ci);
            if (ieq(c.a[2], "on"))
            {
                me->cl_flags &= static_cast<uint8_t>(~(cf_reply_off | cf_skip_this));
                s.quiet.erase(me->fd);
                regate(ci);
                return c.out.ok();
            }
            if (ieq(c.a[2], "off"))
            {
                me->cl_flags |= cf_reply_off;
                s.quiet.insert(me->fd);
                regate(ci);
                return;
            }
            if (ieq(c.a[2], "skip"))
            {
                // The command after this one, which the gate, up from here on, is the first to see.
                if (!(me->cl_flags & cf_reply_off)) me->cl_flags |= cf_skip_this;
                s.quiet.insert(me->fd);
                regate(ci);
                return;
            }
            return c.out.syntax();
        }
        if (ieq(sub, "no-evict") || ieq(sub, "no-touch"))
        {
            const uint8_t f = ieq(sub, "no-evict") ? cf_no_evict : cf_no_touch;
            if (ieq(c.a[2], "on")) me->cl_flags |= f;
            else if (ieq(c.a[2], "off")) me->cl_flags &= static_cast<uint8_t>(~f);
            else return c.out.syntax();
            return c.out.ok();
        }
        if (ieq(sub, "kill")) return client_kill(c);
        if (ieq(sub, "unblock"))
        {
            bool error = false;
            if (c.n == 4)
            {
                if (ieq(c.a[3], "timeout")) error = false;
                else if (ieq(c.a[3], "error")) error = true;
                else return c.out.err("ERR CLIENT UNBLOCK reason should be TIMEOUT or ERROR");
            }
            int64_t id = 0;
            if (!pi64(c.a[2], id)) return c.out.not_int();
            return c.out.integer(unblock(ci, id, error) ? 1 : 0);
        }
        if (ieq(sub, "setname"))
        {
            for (const char ch : c.a[2])
                if (static_cast<unsigned char>(ch) < 33 || static_cast<unsigned char>(ch) > 126)
                    return c.out.err("ERR Client names cannot contain spaces, newlines or special characters.");
            me->client_name.assign(c.a[2]);
            return c.out.ok();
        }
        if (ieq(sub, "getname"))
        {
            if (me->client_name.empty()) return c.out.null();
            return c.out.bulk(me->client_name);
        }
        if (ieq(sub, "setinfo"))
        {
            std::string* dest = nullptr;
            if (ieq(c.a[2], "lib-name")) dest = &meta(me).lib_name;
            else if (ieq(c.a[2], "lib-ver")) dest = &meta(me).lib_ver;
            else return c.out.err("ERR Unrecognized option '" + std::string(c.a[2]) + "'");
            for (const char ch : c.a[3])
                if (static_cast<unsigned char>(ch) < 33 || static_cast<unsigned char>(ch) > 126)
                    return c.out.err("ERR " + std::string(c.a[2]) +
                                     " cannot contain spaces, newlines or special characters.");
            dest->assign(c.a[3]);
            return c.out.ok();
        }
        if (ieq(sub, "pause")) return client_pause(c);
        if (ieq(sub, "unpause"))
        {
            unpause(ci);
            return c.out.ok();
        }
        if (ieq(sub, "tracking"))
        {
            std::string r;
            ci.client_tracking(me, c.a, c.n, r);
            return c.out.b.append(r), void();
        }
        if (ieq(sub, "caching"))
        {
            std::string r;
            ci.client_caching(me, c.a, c.n, r);
            return c.out.b.append(r), void();
        }
        if (ieq(sub, "getredir"))
            return c.out.integer(!me->tracking ? -1 : me->tr_redirect >= 0 ? ci.client_id(me->tr_redirect) : 0);
        if (ieq(sub, "trackinginfo"))
        {
            std::string r;
            ci.client_trackinginfo(me, r);
            if (!c.out.r3) return c.out.b.append(r), void();
            static const auto shape = resp3::parse("{flags:s}");
            std::string t;
            if (resp3::convert(r, shape.get(), t)) c.out.b.append(t);
            else c.out.b.append(r);
            return;
        }
        unknown_sub(c, "client");
    }

    static void client_kill(ext_ctx& c)
    {
        cache_instance& ci = c.ci;
        client_connection* me = c.conn;
        std::string_view addr, laddr;
        bool has_addr = false, has_laddr = false, has_user = false;
        std::string user;
        int type = -1;
        int64_t id = 0, max_age = 0;
        bool skipme = true;
        if (c.n == 3)
        {
            addr = c.a[2];
            has_addr = true;
            skipme = false;
        }
        else if (c.n > 3)
        {
            for (int i = 2; i < c.n; i += 2)
            {
                const bool more = c.n > i + 1;
                const std::string_view o = c.a[i];
                if (ieq(o, "id") && more)
                {
                    if (!pi64(c.a[i + 1], id) || id < 1) return c.out.err("ERR client-id should be greater than 0");
                }
                else if (ieq(o, "maxage") && more)
                {
                    if (!pi64(c.a[i + 1], max_age)) return c.out.err("ERR maxage is not an integer or out of range");
                    if (max_age <= 0) return c.out.err("ERR maxage should be greater than 0");
                }
                else if (ieq(o, "type") && more)
                {
                    type = type_of(c.a[i + 1]);
                    if (type < 0) return c.out.err("ERR Unknown client type '" + std::string(c.a[i + 1]) + "'");
                }
                else if (ieq(o, "addr") && more) { addr = c.a[i + 1]; has_addr = true; }
                else if (ieq(o, "laddr") && more) { laddr = c.a[i + 1]; has_laddr = true; }
                else if (ieq(o, "user") && more)
                {
                    core_state& s = cs(ci);
                    if (!s.users.count(std::string(c.a[i + 1])))
                        return c.out.err("ERR No such user '" + std::string(c.a[i + 1]) + "'");
                    user.assign(c.a[i + 1]);
                    has_user = true;
                }
                else if (ieq(o, "skipme") && more)
                {
                    if (ieq(c.a[i + 1], "yes")) skipme = true;
                    else if (ieq(c.a[i + 1], "no")) skipme = false;
                    else return c.out.syntax();
                }
                else return c.out.syntax();
            }
        }
        else return c.out.syntax();
        const uint64_t now = socketley::turn_clock::now_ns();
        int64_t killed = 0;
        bool self = false;
        std::vector<client_connection*> doomed;
        each_client(ci, [&](client_connection* x) {
            if (has_addr && cache_peer_addr(x->fd, false) != addr) return;
            if (has_laddr && cache_peer_addr(x->fd, true) != laddr) return;
            if (type >= 0 && type_of(x) != type) return;
            if (id != 0 && ci.client_id(x->fd) != id) return;
            if (has_user && user_name(x) != user) return;
            if (x == me && skipme) return;
            if (max_age != 0 && static_cast<int64_t>((now - x->cl_since_ns) / 1000000000ull) < max_age) return;
            if (x == me) self = true;
            else doomed.push_back(x);
            ++killed;
        });
        for (client_connection* x : doomed) kill(ci, x);
        if (c.n == 3)
        {
            if (killed == 0) c.out.err("ERR No such client");
            else c.out.ok();
        }
        else c.out.integer(killed);
        if (self) me->quit_after_flush = true;
    }

    static bool unblock(cache_instance& ci, int64_t id, bool error)
    {
        if (id < 0 || id >= cache_instance::MAX_FDS) return false;
        client_connection* t = ci.m_conn_idx[static_cast<int>(id)];
        if (!t || !t->blocked || t->closing) return false;
        auto it = ci.m_wait_fd.find(t->fd);
        if (it == ci.m_wait_fd.end()) return false;
        auto b = ci.m_blocked.find(it->second);
        if (b == ci.m_blocked.end()) return false;
        if (core_state* s = cs_if(ci); s && s->paused.count(it->second)) return false;
        std::string reply;
        if (error) reply = "-UNBLOCKED client unblocked via CLIENT UNBLOCK\r\n";
        else if (!b->second.rerun.empty()) reply = b->second.timeout_reply;
        else reply = t->resp_proto == 3 ? "_\r\n" : "*-1\r\n";
        ci.forget_waiter(it->second);
        ++t->cl_cmds;
        t->write_queue.push_coalesced(reply, client_connection::WRITE_COALESCE_LIMIT);
        t->blocked = false;
        if (!t->write_pending && !ci.flush_write_queue(t)) { t->closing = true; return true; }
        ci.pump(t);
        if (!ci.flush_responses(t)) t->closing = true;
        return true;
    }

    // ─── CLIENT PAUSE ────────────────────────────────────────────────────────

    static void client_pause(ext_ctx& c)
    {
        bool all = true;
        if (c.n == 4)
        {
            if (ieq(c.a[3], "write")) all = false;
            else if (!ieq(c.a[3], "all")) return c.out.err("ERR CLIENT PAUSE mode must be WRITE or ALL");
        }
        int64_t ms = 0;
        if (!pi64(c.a[2], ms)) return c.out.err("ERR timeout is not an integer or out of range");
        if (ms < 0) return c.out.err("ERR timeout is negative");
        core_state& s = cs(c.ci);
        const int64_t now = wall_ms();
        const int64_t end = ms > INT64_MAX - now ? INT64_MAX : now + ms;
        const bool active = s.pause_until > now;
        // The more restrictive mode and the later end are kept, as Redis keeps them across pauses.
        if (!active)
        {
            s.pause_all = all;
            s.pause_until = end;
        }
        else
        {
            s.pause_all = s.pause_all || all;
            s.pause_until = std::max(s.pause_until, end);
        }
        regate(c.ci);
        retime_paused(c.ci);
        c.out.ok();
    }

    static void retime_paused(cache_instance& ci)
    {
        core_state& s = cs(ci);
        const int64_t left = s.pause_until - wall_ms();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<int64_t>(left, 1));
        for (uint64_t seq : s.paused)
            if (auto b = ci.m_blocked.find(seq); b != ci.m_blocked.end()) b->second.deadline = deadline;
    }

    static void unpause(cache_instance& ci)
    {
        core_state& s = cs(ci);
        s.pause_until = 0;
        s.pause_all = false;
        regate(ci);
        const std::set<uint64_t> held = std::move(s.paused);
        s.paused.clear();
        for (uint64_t seq : held)
        {
            auto b = ci.m_blocked.find(seq);
            if (b == ci.m_blocked.end()) continue;
            const int fd = b->second.fd;
            std::vector<std::string> rerun = b->second.rerun;
            ci.forget_waiter(seq);
            client_connection* t = fd >= 0 && fd < cache_instance::MAX_FDS ? ci.m_conn_idx[fd] : nullptr;
            if (t && !t->closing) resume(ci, t, rerun);
        }
    }

    // A paused command run now that the pause is over (or parked again if a new one began).
    static void resume(cache_instance& ci, client_connection* t, const std::vector<std::string>& rerun)
    {
        t->blocked = false;
        std::vector<std::string_view> v(rerun.begin(), rerun.end());
        ci.process_resp_command(t, v.data(), static_cast<int>(v.size()));
        if (t->blocked) return;
        ci.pump(t);
        if (!ci.flush_responses(t)) t->closing = true;
    }

    // Whether a command waits out a pause: under ALL every command, under WRITE what may write.
    static bool pause_holds(cache_instance& ci, client_connection* conn, int idx, const std::string_view* a, int n)
    {
        core_state& s = cs(ci);
        if (s.pause_until == 0) return false;
        if (wall_ms() >= s.pause_until)
        {
            s.pause_until = 0;
            regate(ci);
            return false;
        }
        if (conn->fd < 0 || conn->is_follower) return false;
        const cmd_meta& m = metas()[static_cast<size_t>(idx)];
        const std::string_view name = m.info->name;
        // CLIENT UNPAUSE and the pause's own neighbours stay answerable, as Redis serves them.
        if (m.parent >= 0 && metas()[static_cast<size_t>(m.parent)].info->name == "client") return false;
        if (s.pause_all) return true;
        if (conn->in_multi && name != "exec") return false;
        if (m.flags & (mf_write | mf_may_replicate)) return true;
        if (name == "exec")
        {
            for (const std::string& q : conn->multi_queue)
            {
                std::string_view qa[4];
                int qn = 0;
                // The queued command's name is its first bulk: "*N\r\n$L\r\nNAME\r\n".
                size_t p = q.find("\r\n");
                if (p == std::string::npos) continue;
                p = q.find("\r\n", p + 2);
                if (p == std::string::npos) continue;
                const size_t e = q.find("\r\n", p + 2);
                qa[qn++] = std::string_view(q).substr(p + 2, e - p - 2);
                const int qi = meta_of(qa[0]);
                if (qi < 0) continue;
                const std::string_view qname = metas()[static_cast<size_t>(qi)].info->name;
                if (metas()[static_cast<size_t>(qi)].flags & (mf_write | mf_may_replicate)) return true;
                if (qname == "eval" || qname == "evalsha" || qname == "fcall")
                {
                    const size_t b0 = q.find("\r\n", e + 2);
                    if (b0 == std::string::npos) return true;
                    const size_t b1 = q.find("\r\n", b0 + 2);
                    const std::string_view body = std::string_view(q).substr(b0 + 2, b1 - b0 - 2);
                    if (!script_ro_by_body(ci, qname, body)) return true;
                }
            }
            return false;
        }
        if (name == "eval" || name == "evalsha" || name == "fcall")
            return n >= 2 && !script_ro_by_body(ci, name, a[1]);
        return false;
    }

    static bool script_ro_by_body(cache_instance& ci, std::string_view cmd, std::string_view arg);

    // A held command's deadline came: the pause is over and every held command runs in the order it came, or the
    // pause was made longer and it waits on.
    static void paused_due(cache_instance& ci, uint64_t seq)
    {
        core_state& s = cs(ci);
        if (s.pause_until == 0 || wall_ms() >= s.pause_until)
        {
            unpause(ci);
            return;
        }
        if (!s.paused.count(seq)) return;
        retime_paused(ci);
        ci.arm_block_timer();
    }

    static void park(cache_instance& ci, client_connection* conn, const std::string_view* a, int n)
    {
        core_state& s = cs(ci);
        cache_instance::blocked_pop w;
        w.fd = conn->fd;
        w.resp = true;
        w.seq = ++ci.m_block_seq;
        for (int i = 0; i < n; ++i) w.rerun.emplace_back(a[i]);
        w.paused = true;
        const int64_t left = s.pause_until - wall_ms();
        w.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<int64_t>(left, 1));
        const uint64_t seq = w.seq;
        ci.m_blocked.emplace(seq, std::move(w));
        ++ci.m_ticking_waiters;
        ci.m_wait_fd[conn->fd] = seq;
        conn->blocked = true;
        s.paused.insert(seq);
        ci.arm_block_timer();
    }

    // ─── the gate ────────────────────────────────────────────────────────────

    static void log_denial(cache_instance& ci, client_connection* conn, int reason, std::string_view context,
                           std::string object, std::string_view user)
    {
        core_state& s = cs(ci);
        if (reason == ar_auth) ++s.auth_failures;
        else if (reason == ar_cmd) ++s.denied_cmd;
        else if (reason == ar_key) ++s.denied_key;
        else ++s.denied_channel;
        if (s.acl_log_max == 0) return;
        acl_log_entry e;
        e.reason = reason;
        e.context = std::string(context);
        e.object = std::move(object);
        e.user = std::string(user);
        e.created_ms = e.updated_ms = wall_ms();
        if (conn && conn->fd >= 0) info_line(ci, conn, conn, e.cinfo);
        if (!e.cinfo.empty() && e.cinfo.back() == '\n') e.cinfo.pop_back();
        for (size_t i = 0; i < s.acl_log.size() && i < 10; ++i)
        {
            acl_log_entry& o = s.acl_log[i];
            if (o.reason == e.reason && o.context == e.context && o.object == e.object && o.user == e.user &&
                std::abs(o.updated_ms - e.updated_ms) <= 60000)
            {
                o.cinfo = std::move(e.cinfo);
                o.updated_ms = e.updated_ms;
                ++o.count;
                acl_log_entry moved = std::move(o);
                s.acl_log.erase(s.acl_log.begin() + static_cast<long>(i));
                s.acl_log.push_front(std::move(moved));
                return;
            }
        }
        e.id = s.acl_log_next++;
        s.acl_log.push_front(std::move(e));
        while (s.acl_log.size() > s.acl_log_max) s.acl_log.pop_back();
    }

    // The ACL's word on a command of this connection: true when it was refused here (its error written).
    static bool acl_refuses(cache_instance& ci, client_connection* conn, int idx, const std::string_view* a, int n,
                            std::string& rb, std::string_view context)
    {
        core_state& s = cs(ci);
        const cmd_meta& m = metas()[static_cast<size_t>(idx)];
        const acl_user& d = s.users.at("default");
        if ((conn->cl_flags & cf_noauth) && !(m.flags & mf_no_auth))
        {
            if (!((d.flags & uf_nopass) && (d.flags & uf_on)))
            {
                rb.append("-NOAUTH Authentication required.\r\n");
                return true;
            }
            conn->cl_flags &= static_cast<uint8_t>(~cf_noauth);
        }
        const acl_user* u = user_of(ci, conn);
        if (!u) return false;
        int pos = 0;
        const int r = user_check(*u, idx, a, n, pos);
        if (r == ar_ok) return false;
        log_denial(ci, conn, r, context, r == ar_cmd ? m.full : std::string(a[pos]), u->name);
        rb.append("-NOPERM ");
        rb.append(acl_error(r, *u, idx, a[pos], false));
        rb.append("\r\n");
        return true;
    }

    // Every command of a connection while the gate is up, before it runs.
    static void observe(cache_instance& ci, client_connection* conn, std::string_view* args, int argc)
    {
        ext_state& x = *ci.m_xs;
        core_state& s = cs(ci);
        const int idx = resolve(args, argc);
        if (idx >= 0 && arity_fits(idx, argc) && conn->fd >= 0)
        {
            if (s.pause_until != 0 && pause_holds(ci, conn, idx, args, argc))
            {
                park(ci, conn, args, argc);
                return;
            }
            std::string refused;
            if (s.acl_on && acl_refuses(ci, conn, idx, args, argc, refused, conn->in_multi ? "multi" : "toplevel"))
            {
                // Behind the replies of commands still out with a sibling shard, as every reply is.
                ci.run_in_reply_order(conn, [&] { conn->response_buf += refused; });
                if (conn->in_multi) conn->multi_broken = true;
                return;
            }
        }
        constexpr uint8_t any_quiet = cf_reply_off | cf_skip_this;
        const uint8_t quiet = conn->cl_flags & any_quiet;
        const size_t at = conn->response_buf.size();
        const bool reply_cmd = quiet && idx >= 0 && metas()[static_cast<size_t>(idx)].full == "client|reply";
        // A reply that waits for a sibling shard is left out when its slot is put together; CLIENT REPLY answers alone.
        ci.m_reply_quiet = quiet && !reply_cmd;
        x.in_gate = true;
        ci.ext_observe(conn, args, argc);
        x.in_gate = false;
        ci.m_reply_quiet = false;
        if (!quiet && !(conn->cl_flags & any_quiet)) return;
        // A reply the client asked not to get is dropped once written, as Redis drops it: all while OFF, and the one
        // command after SKIP, unless that command was CLIENT REPLY ON.
        const bool drop =
            (conn->cl_flags & cf_reply_off) || ((quiet & cf_skip_this) && (conn->cl_flags & cf_skip_this));
        if (drop && conn->response_buf.size() >= at) conn->response_buf.resize(at);
        if ((quiet & cf_skip_this) && !reply_cmd) conn->cl_flags &= static_cast<uint8_t>(~cf_skip_this);
        if (!(conn->cl_flags & any_quiet))
        {
            s.quiet.erase(conn->fd);
            regate(ci);
        }
    }

    // ─── AUTH, HELLO, PING ───────────────────────────────────────────────────

    // True when `user` with `pass` may log in; the connection is then theirs.
    static bool authenticate(cache_instance& ci, client_connection* conn, std::string_view user, std::string_view pass,
                             std::string_view context)
    {
        core_state& s = cs(ci);
        auto it = s.users.find(std::string(user));
        bool ok = false;
        if (it != s.users.end() && !(it->second.flags & uf_off))
        {
            if (it->second.flags & uf_nopass) ok = true;
            else
            {
                const std::string h = sha256_hex(pass);
                ok = std::find(it->second.passwords.begin(), it->second.passwords.end(), h) !=
                     it->second.passwords.end();
            }
        }
        if (!ok)
        {
            log_denial(ci, conn, ar_auth, context, "AUTH", user);
            return false;
        }
        conn->cl_flags &= static_cast<uint8_t>(~cf_noauth);
        if (user == "default" && conn->cl_meta) conn->cl_meta->user = "default";
        else if (user != "default") meta(conn).user = std::string(user);
        regate(ci);
        return true;
    }

    static void auth(ext_ctx& c)
    {
        if (c.n > 3) return c.out.syntax();
        core_state& s = cs(c.ci);
        std::string_view user = "default", pass;
        if (c.n == 2)
        {
            const acl_user& d = s.users.at("default");
            if (d.flags & uf_nopass)
                return c.out.err("ERR AUTH <password> called without any password configured for the default user. "
                                 "Are you sure your configuration is correct?");
            pass = c.a[1];
        }
        else
        {
            user = c.a[1];
            pass = c.a[2];
        }
        if (authenticate(c.ci, c.conn, user, pass, c.in_multi() ? "multi" : "toplevel")) return c.out.ok();
        c.out.err("WRONGPASS invalid username-password pair or user is disabled.");
    }

    static void hello(ext_ctx& c)
    {
        client_connection* conn = c.conn;
        int64_t ver = conn->resp_proto;
        if (c.n >= 2)
        {
            if (!pi64(c.a[1], ver) && !(c.a[1].size() > 1 && c.a[1][0] == '0' && pi64(c.a[1].substr(1), ver)))
                return c.out.err("ERR Protocol version is not an integer or out of range");
            if (ver != 2 && ver != 3) return c.out.err("NOPROTO unsupported protocol version");
        }
        std::string_view user, pass, name;
        bool has_auth = false, has_name = false;
        for (int i = 2; i < c.n; ++i)
        {
            const int more = c.n - i - 1;
            if (ieq(c.a[i], "auth") && more >= 2)
            {
                has_auth = true;
                user = c.a[i + 1];
                pass = c.a[i + 2];
                i += 2;
            }
            else if (ieq(c.a[i], "setname") && more >= 1)
            {
                has_name = true;
                name = c.a[i + 1];
                i += 1;
            }
            else
            {
                std::string m = "ERR Syntax error in HELLO option '";
                m.append(c.a[i]);
                m += '\'';
                return c.out.err(m);
            }
        }
        if (has_auth && !authenticate(c.ci, conn, user, pass, "toplevel"))
            return c.out.err("WRONGPASS invalid username-password pair or user is disabled.");
        if (!has_auth && (conn->cl_flags & cf_noauth))
        {
            core_state* s = cs_if(c.ci);
            const acl_user* d = s ? &s->users.at("default") : nullptr;
            if (d && !((d->flags & uf_nopass) && (d->flags & uf_on)))
                return c.out.err("NOAUTH HELLO must be called with the client already authenticated, otherwise the "
                                 "HELLO <proto> AUTH <user> <pass> option can be used to authenticate the client and "
                                 "select the RESP protocol version at the same time");
        }
        if (has_name)
            for (const char ch : name)
                if (static_cast<unsigned char>(ch) < 33 || static_cast<unsigned char>(ch) > 126)
                    return c.out.err("ERR Client names cannot contain spaces, newlines or special characters.");
        if (has_name) conn->client_name.assign(name);
        conn->resp_proto = static_cast<uint8_t>(ver);
        rw o{c.out.b, ver == 3};
        o.map(7);
        o.bulk("server");
        o.bulk("socketley");
        o.bulk("version");
        o.bulk(cache_dialect_version);
        o.bulk("proto");
        o.integer(ver);
        o.bulk("id");
        o.integer(conn->fd);
        o.bulk("mode");
        o.bulk(c.ci.m_shard_n > 1 && c.ci.m_cluster_on ? "cluster" : "standalone");
        o.bulk("role");
        o.bulk(c.ci.m_mode == cache_mode_readonly ? "replica" : "master");
        o.bulk("modules");
        const auto& mods = cache_module_list();
        o.arr(mods.size());
        for (const auto& [name, mv] : mods)
        {
            o.map(4);
            o.bulk("name");
            o.bulk(name);
            o.bulk("ver");
            o.integer(mv);
            o.bulk("path");
            o.bulk("");
            o.bulk("args");
            o.arr(0);
        }
    }

    // A new connection while a password guards the default user starts unauthenticated.
    static void connected(cache_instance& ci, client_connection* conn)
    {
        core_state* s = cs_if(ci);
        if (!s) return;
        const acl_user& d = s->users.at("default");
        if (!((d.flags & uf_nopass) && (d.flags & uf_on))) conn->cl_flags |= cf_noauth;
    }

    // ─── ACL ─────────────────────────────────────────────────────────────────

    static void acl(ext_ctx& c);
    static void acl_getuser(ext_ctx& c, const acl_user& u);
    static void sel_fields(rw& o, const acl_sel& s);

    // A user changed or went: connections authenticated as one that is gone are closed, as Redis closes them.
    static void drop_user_clients(cache_instance& ci, std::string_view user, client_connection* me)
    {
        each_client(ci, [&](client_connection* x) {
            if (user_name(x) != user) return;
            if (x == me) me->quit_after_flush = true;
            else kill(ci, x);
        });
    }

    // ─── scripting, HOTKEYS, CLUSTER, the shards ─────────────────────────────

    static void function(ext_ctx& c);
    static void fcall(ext_ctx& c, bool ro);
    static void eval_ro(ext_ctx& c);
    static void script(ext_ctx& c);
    static bool script_begin(cache_instance& ci, client_connection* conn, std::string_view body, std::string& rb);
    static void script_end(cache_instance& ci);
    static bool script_refuses(cache_instance& ci, client_connection* conn, std::string_view* a, int n,
                               std::string& rb);
#ifndef SOCKETLEY_NO_LUA
    static core_state& fs(cache_instance& ci);
    static void fs_save(cache_instance& ci);
    static void fs_reindex(core_state& s);
    static bool fs_install(cache_instance& ci, const std::vector<std::string>& codes, int policy, bool load_words,
                           std::string& err, std::string* name);
#endif
    static void hotkeys(ext_ctx& c);
    static void hot(cache_instance& ci, const std::vector<std::string>& keys, uint64_t net, uint64_t us);
    static void cluster(ext_ctx& c);
    static void backup(ext_ctx& c);
    static bool route(cache_instance& ci, client_connection* conn, uint32_t h, std::string_view* a, int n);
};

void core_c::sel_fields(rw& o, const acl_sel& s)
{
    o.bulk("commands");
    o.bulk(describe_cmds(s));
    o.bulk("keys");
    if (s.allkeys) o.bulk("~*");
    else
    {
        std::string k;
        for (const auto& p : s.keys)
        {
            if (!k.empty()) k += ' ';
            k += pattern_text(p);
        }
        o.bulk(k);
    }
    o.bulk("channels");
    if (s.allchannels) o.bulk("&*");
    else
    {
        std::string k;
        for (const auto& p : s.channels)
        {
            if (!k.empty()) k += ' ';
            k += '&';
            k += p;
        }
        o.bulk(k);
    }
}

void core_c::acl_getuser(ext_ctx& c, const acl_user& u)
{
    rw& o = c.out;
    o.map(6);
    o.bulk("flags");
    static constexpr std::pair<uint8_t, std::string_view> fl[] = {
        {uf_on, "on"}, {uf_off, "off"}, {uf_nopass, "nopass"}, {uf_skip_sanitize, "skip-sanitize-payload"},
        {uf_sanitize, "sanitize-payload"}};
    size_t nf = 0;
    for (const auto& [f, nme] : fl)
        if (u.flags & f) ++nf;
    o.set(nf);
    for (const auto& [f, nme] : fl)
        if (u.flags & f) o.bulk(nme);
    o.bulk("passwords");
    o.arr(u.passwords.size());
    for (const auto& p : u.passwords) o.bulk(p);
    sel_fields(o, u.sels[0]);
    o.bulk("selectors");
    o.arr(u.sels.size() - 1);
    for (size_t i = 1; i < u.sels.size(); ++i)
    {
        o.map(3);
        sel_fields(o, u.sels[i]);
    }
}

void core_c::acl(ext_ctx& c)
{
    cache_instance& ci = c.ci;
    core_state& s = cs(ci);
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "acl")) return;
    if (ieq(sub, "setuser") && c.n >= 3)
    {
        const std::string name(c.a[2]);
        if (has_space(name)) return c.out.err("ERR Usernames can't contain spaces or null characters");
        // Selector words joined back where a "(" opened and a ")" has not closed yet, as Redis merges them.
        std::vector<std::string> ops;
        int open = -1;
        std::string cur;
        for (int i = 3; i < c.n; ++i)
        {
            const std::string_view op = c.a[i];
            if (open < 0 && !op.empty() && op[0] == '(' && op.back() != ')')
            {
                cur.assign(op);
                open = i;
                continue;
            }
            if (open >= 0)
            {
                cur += ' ';
                cur.append(op);
                if (!op.empty() && op.back() == ')')
                {
                    ops.push_back(std::move(cur));
                    cur.clear();
                    open = -1;
                }
                continue;
            }
            ops.emplace_back(op);
        }
        if (open >= 0)
            return c.out.err("ERR Unmatched parenthesis in acl selector starting at '" + std::string(c.a[open]) + "'.");
        auto it = s.users.find(name);
        acl_user tmp;
        tmp.name = name;
        if (it != s.users.end()) tmp = it->second;
        for (const std::string& op : ops)
            if (const acl_err e = set_user(tmp, op); e != ae_ok)
                return c.out.err("ERR Error in ACL SETUSER modifier '" + op + "': " + acl_err_text(e));
        s.users[name] = std::move(tmp);
        regate(ci);
        return c.out.ok();
    }
    if (ieq(sub, "deluser") && c.n >= 3)
    {
        for (int i = 2; i < c.n; ++i)
            if (c.a[i] == "default") return c.out.err("ERR The 'default' user cannot be removed");
        int64_t gone = 0;
        for (int i = 2; i < c.n; ++i)
            if (s.users.erase(std::string(c.a[i])))
            {
                ++gone;
                drop_user_clients(ci, c.a[i], c.conn);
            }
        regate(ci);
        return c.out.integer(gone);
    }
    if (ieq(sub, "getuser") && c.n == 3)
    {
        auto it = s.users.find(std::string(c.a[2]));
        if (it == s.users.end()) return c.out.null();
        return acl_getuser(c, it->second);
    }
    if ((ieq(sub, "list") || ieq(sub, "users")) && c.n == 2)
    {
        c.out.arr(s.users.size());
        for (const auto& [n, u] : s.users)
            if (ieq(sub, "users")) c.out.bulk(n);
            else c.out.bulk("user " + n + " " + describe_user(u));
        return;
    }
    if (ieq(sub, "whoami") && c.n == 2) return c.out.bulk(user_name(c.conn));
    if (ieq(sub, "load") || ieq(sub, "save"))
        return c.out.err("ERR This Redis instance is not configured to use an ACL file. You may want to specify users "
                         "via the ACL SETUSER command and then issue a CONFIG REWRITE (assuming you have a Redis "
                         "configuration file set) in order to store users in the Redis configuration.");
    if (ieq(sub, "cat") && c.n == 2)
    {
        c.out.arr(cat_count);
        for (const auto& n : cat_names) c.out.bulk(n);
        return;
    }
    if (ieq(sub, "cat") && c.n == 3)
    {
        const int b = cat_of(c.a[2]);
        if (b < 0) return c.out.err("ERR Unknown category '" + std::string(c.a[2].substr(0, 128)) + "'");
        std::vector<std::string_view> names;
        for (const cmd_meta& m : metas())
            if (m.cats & (1u << b)) names.emplace_back(m.full);
        c.out.arr(names.size());
        for (auto nme : names) c.out.bulk(nme);
        return;
    }
    if (ieq(sub, "genpass") && (c.n == 2 || c.n == 3))
    {
        int64_t bits = 256;
        if (c.n == 3 && !pi64(c.a[2], bits)) return c.out.not_int();
        if (bits <= 0 || bits > 4096)
            return c.out.err("ERR ACL GENPASS argument must be the number of bits for the output password, a positive "
                             "number up to 4096");
        const size_t chars = static_cast<size_t>((bits + 3) / 4);
        std::vector<unsigned char> raw((chars + 1) / 2);
        RAND_bytes(raw.data(), static_cast<int>(raw.size()));
        static const char hx[] = "0123456789abcdef";
        std::string p;
        for (unsigned char b : raw) { p += hx[b >> 4]; p += hx[b & 15]; }
        p.resize(chars);
        return c.out.bulk(p);
    }
    if (ieq(sub, "log") && (c.n == 2 || c.n == 3))
    {
        int64_t count = 10;
        if (c.n == 3)
        {
            if (ieq(c.a[2], "reset"))
            {
                s.acl_log.clear();
                return c.out.ok();
            }
            if (!pi64(c.a[2], count)) return c.out.not_int();
            if (count < 0) count = 0;
        }
        const size_t k = std::min<size_t>(static_cast<size_t>(count), s.acl_log.size());
        const int64_t now = wall_ms();
        c.out.arr(k);
        for (size_t i = 0; i < k; ++i)
        {
            const acl_log_entry& e = s.acl_log[i];
            c.out.map(10);
            c.out.bulk("count");
            c.out.integer(static_cast<int64_t>(e.count));
            c.out.bulk("reason");
            c.out.bulk(e.reason == ar_cmd ? "command" : e.reason == ar_key ? "key" : e.reason == ar_channel ? "channel"
                                                                                                           : "auth");
            c.out.bulk("context");
            c.out.bulk(e.context);
            c.out.bulk("object");
            c.out.bulk(e.object);
            c.out.bulk("username");
            c.out.bulk(e.user);
            c.out.bulk("age-seconds");
            c.out.dbl(static_cast<double>(now - e.updated_ms) / 1000.0);
            c.out.bulk("client-info");
            c.out.bulk(e.cinfo);
            c.out.bulk("entry-id");
            c.out.integer(static_cast<int64_t>(e.id));
            c.out.bulk("timestamp-created");
            c.out.integer(e.created_ms);
            c.out.bulk("timestamp-last-updated");
            c.out.integer(e.updated_ms);
        }
        return;
    }
    if (ieq(sub, "dryrun") && c.n >= 4)
    {
        auto it = s.users.find(std::string(c.a[2]));
        if (it == s.users.end()) return c.out.err("ERR User '" + std::string(c.a[2]) + "' not found");
        const int idx = resolve(c.a + 3, c.n - 3);
        if (idx < 0) return c.out.err("ERR Command '" + std::string(c.a[3]) + "' not found");
        if (!arity_fits(idx, c.n - 3))
            return c.out.err("ERR wrong number of arguments for '" + metas()[static_cast<size_t>(idx)].full +
                             "' command");
        int pos = 0;
        const int r = user_check(it->second, idx, c.a + 3, c.n - 3, pos);
        if (r != ar_ok) return c.out.bulk(acl_error(r, it->second, idx, c.a[3 + pos], true));
        return c.out.ok();
    }
    if (ieq(sub, "help") && c.n == 2) return help(c, "acl");
    std::string up = "ERR unknown subcommand or wrong number of arguments for '";
    up.append(sub);
    up += "'. Try ACL HELP.";
    if (cache_command_info("acl|" + lower(sub)) == nullptr) return unknown_sub(c, "acl");
    c.out.err(up);
}

namespace
{

void cmd_client(ext_ctx& c) { core_c::client(c); }
void cmd_auth(ext_ctx& c) { core_c::auth(c); }
void cmd_hello(ext_ctx& c) { core_c::hello(c); }
void cmd_acl(ext_ctx& c) { core_c::acl(c); }

}   // namespace

// The gate's door from cache_ext.cpp's hooks, and a connection's first moment.
void core_c_observe(cache_instance& ci, client_connection* conn, std::string_view* args, int argc)
{
    core_c::observe(ci, conn, args, argc);
}


// ─── scripting ─────────────────────────────────────────────────────────────

namespace
{

int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

// Words as Redis's sdssplitargs reads them: split at spaces, "..." with C escapes and \xHH, '...' with \' alone;
// false when a quote is left open or a closing quote runs into the next word.
bool split_quoted(std::string_view s, std::vector<std::string>& out)
{
    out.clear();
    size_t i = 0;
    for (;;)
    {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i >= s.size()) return true;
        std::string cur;
        bool dq = false, sq = false;
        for (;;)
        {
            if (i >= s.size())
            {
                if (dq || sq) return false;
                break;
            }
            const char ch = s[i];
            if (dq)
            {
                if (ch == '\\' && i + 3 < s.size() && s[i + 1] == 'x' && hex_val(s[i + 2]) >= 0 &&
                    hex_val(s[i + 3]) >= 0)
                {
                    cur += static_cast<char>(hex_val(s[i + 2]) * 16 + hex_val(s[i + 3]));
                    i += 4;
                }
                else if (ch == '\\' && i + 1 < s.size())
                {
                    char e = s[i + 1];
                    switch (e)
                    {
                        case 'n': e = '\n'; break;
                        case 'r': e = '\r'; break;
                        case 't': e = '\t'; break;
                        case 'b': e = '\b'; break;
                        case 'a': e = '\a'; break;
                        default: break;
                    }
                    cur += e;
                    i += 2;
                }
                else if (ch == '"')
                {
                    if (i + 1 < s.size() && !std::isspace(static_cast<unsigned char>(s[i + 1]))) return false;
                    ++i;
                    break;
                }
                else
                {
                    cur += ch;
                    ++i;
                }
                continue;
            }
            if (sq)
            {
                if (ch == '\\' && i + 1 < s.size() && s[i + 1] == '\'')
                {
                    cur += '\'';
                    i += 2;
                }
                else if (ch == '\'')
                {
                    if (i + 1 < s.size() && !std::isspace(static_cast<unsigned char>(s[i + 1]))) return false;
                    ++i;
                    break;
                }
                else
                {
                    cur += ch;
                    ++i;
                }
                continue;
            }
            if (std::isspace(static_cast<unsigned char>(ch))) break;
            if (ch == '"') dq = true;
            else if (ch == '\'') sq = true;
            else cur += ch;
            ++i;
        }
        out.push_back(std::move(cur));
    }
}

bool name_chars_ok(std::string_view n)
{
    if (n.empty()) return false;
    for (const char ch : n)
        if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '_') return false;
    return true;
}

// A library's first line, "#!<engine> name=<name>", as FUNCTION LOAD reads it: its name, or Redis's error text.
bool parse_lib_header(std::string_view code, std::string& name, std::string& err)
{
    name.clear();
    if (code.size() < 2 || code[0] != '#' || code[1] != '!')
    {
        err = "ERR Missing library metadata";
        return false;
    }
    const size_t nl = code.find('\n');
    if (nl == std::string_view::npos)
    {
        err = "ERR Invalid library metadata";
        return false;
    }
    const std::string_view line = code.substr(2, nl - 2);
    std::vector<std::string> parts;
    if (!split_quoted(line, parts))
    {
        err = "ERR Invalid library metadata";
        return false;
    }
    // An engine left out ("#! name=x") is the empty one, which no engine is.
    if (line.empty() || std::isspace(static_cast<unsigned char>(line[0]))) parts.insert(parts.begin(), std::string());
    if (parts.empty())
    {
        err = "ERR Invalid library metadata";
        return false;
    }
    for (const std::string& p : parts)
        if (p.find('\r') != std::string::npos || p.find('\n') != std::string::npos)
        {
            err = "ERR Invalid symbols in library metadata";
            return false;
        }
    bool named = false;
    for (size_t i = 1; i < parts.size(); ++i)
    {
        if (parts[i].size() >= 5 && ieq(std::string_view(parts[i]).substr(0, 5), "name="))
        {
            if (named)
            {
                err = "ERR Invalid metadata value, name argument was given multiple times";
                return false;
            }
            name = parts[i].substr(5);
            named = true;
        }
        else
        {
            err = "ERR Invalid metadata value given: " + parts[i];
            return false;
        }
    }
    if (!named)
    {
        err = "ERR Library name was not given";
        return false;
    }
    if (!ieq(parts[0], "lua"))
    {
        err = "ERR Engine '" + parts[0] + "' not found";
        return false;
    }
    if (!name_chars_ok(name))
    {
        err = "ERR Library names can only contain letters, numbers, or underscores(_) and must be at least one "
              "character long";
        return false;
    }
    return true;
}

// EVAL's shebang, "#!lua [flags=a,b]": its flags, sf_compat when there is none, or Redis's error text.
bool parse_eval_shebang(std::string_view body, uint32_t& flags, std::string& err)
{
    flags = sf_compat;
    if (body.size() < 2 || body[0] != '#' || body[1] != '!') return true;
    const size_t nl = body.find('\n');
    std::vector<std::string> parts;
    if (nl == std::string_view::npos || !split_quoted(body.substr(0, nl), parts) || parts.empty())
    {
        err = "ERR Invalid script shebang";
        return false;
    }
    if (!ieq(parts[0], "#!lua"))
    {
        err = "ERR Unexpected engine in script shebang: " + parts[0];
        return false;
    }
    flags = 0;
    for (size_t i = 1; i < parts.size(); ++i)
    {
        const std::string_view p = parts[i];
        if (p.substr(0, 6) != "flags=")
        {
            err = "ERR Unknown lua shebang option: " + parts[i];
            return false;
        }
        std::string_view rest = p.substr(6);
        while (!rest.empty())
        {
            const size_t comma = rest.find(',');
            const std::string_view f = rest.substr(0, comma);
            if (f == "no-writes") flags |= sf_no_writes;
            else if (f == "allow-oom") flags |= sf_allow_oom;
            else if (f == "allow-stale") flags |= sf_allow_stale;
            else if (f == "no-cluster") flags |= sf_no_cluster;
            else if (f == "allow-cross-slot-keys") flags |= sf_allow_cross_slot;
            else
            {
                err = "ERR Unexpected flag in script shebang: " + std::string(f);
                return false;
            }
            if (comma == std::string_view::npos) break;
            rest = rest.substr(comma + 1);
            if (rest.empty())
            {
                err = "ERR Unexpected flag in script shebang: ";
                return false;
            }
        }
    }
    return true;
}

// FUNCTION DUMP's payload: per library its opcode and its code, then the version and a CRC-64 of all before.
constexpr uint8_t fn_dump_op = 245;
constexpr uint16_t fn_dump_version = 1;

void fn_seal(std::string& out)
{
    out.append(reinterpret_cast<const char*>(&fn_dump_version), 2);
    const uint64_t c = socketley::crc::crc64nvme(out.data(), out.size());
    out.append(reinterpret_cast<const char*>(&c), 8);
}

void fn_add(std::string& out, std::string_view code)
{
    out.push_back(static_cast<char>(fn_dump_op));
    const uint32_t len = static_cast<uint32_t>(code.size());
    out.append(reinterpret_cast<const char*>(&len), 4);
    out.append(code);
}

bool fn_undump(std::string_view p, std::vector<std::string>& codes)
{
    codes.clear();
    if (p.size() < 10) return false;
    uint16_t ver = 0;
    uint64_t crc = 0;
    std::memcpy(&ver, p.data() + p.size() - 10, 2);
    std::memcpy(&crc, p.data() + p.size() - 8, 8);
    if (ver != fn_dump_version || socketley::crc::crc64nvme(p.data(), p.size() - 8) != crc) return false;
    std::string_view body = p.substr(0, p.size() - 10);
    while (!body.empty())
    {
        if (body.size() < 5 || static_cast<uint8_t>(body[0]) != fn_dump_op) return false;
        uint32_t n = 0;
        std::memcpy(&n, body.data() + 1, 4);
        if (body.size() - 5 < n) return false;
        codes.emplace_back(body.substr(5, n));
        body.remove_prefix(5 + static_cast<size_t>(n));
    }
    return true;
}

}   // namespace

#ifndef SOCKETLEY_NO_LUA

namespace
{

std::string fn_dump(const std::map<std::string, fn_lib>& libs)
{
    std::string out;
    for (const auto& [n, l] : libs) fn_add(out, l.code);
    fn_seal(out);
    return out;
}

enum { fp_flush = 0, fp_append = 1, fp_replace = 2 };

}   // namespace

core_state& core_c::fs(cache_instance& ci)
{
    core_state& s = cs(ci);
    // A dump read since (a restart, DEBUG RELOAD, a follower's first copy) holds the libraries to run.
    if (s.fn_gen != ci.m_store.functions_gen)
    {
        s.fn_gen = ci.m_store.functions_gen;
        std::vector<std::string> codes;
        const std::string blob = ci.m_store.functions_blob;
        std::string err;
        if (!blob.empty() && fn_undump(blob, codes)) fs_install(ci, codes, fp_flush, false, err, nullptr);
        else if (blob.empty()) fs_install(ci, {}, fp_flush, false, err, nullptr);
    }
    return s;
}

void core_c::fs_save(cache_instance& ci)
{
    core_state& s = cs(ci);
    ci.m_store.functions_blob = s.libs.empty() ? std::string() : fn_dump(s.libs);
}

void core_c::fs_reindex(core_state& s)
{
    s.fns.clear();
    for (const auto& [ln, l] : s.libs)
        for (size_t i = 0; i < l.fns.size(); ++i) s.fns[lower(l.fns[i].name)] = {ln, i};
}

// Libraries put in place together or not at all: FLUSH drops the others first, APPEND refuses a name taken, REPLACE
// replaces a library of the same name; a function named by a library that stays is refused either way.
bool core_c::fs_install(cache_instance& ci, const std::vector<std::string>& codes, int policy, bool load_words,
                        std::string& err, std::string* name)
{
    core_state& s = cs(ci);
    auto& eng = ci.m_scripts;
    std::vector<fn_lib> fresh;
    const auto drop_fresh = [&] {
        for (fn_lib& l : fresh)
            for (const auto& f : l.fns) eng.drop_function(f.ref);
    };
    std::set<std::string> names;
    for (const std::string& code : codes)
    {
        fn_lib l;
        if (!parse_lib_header(code, l.name, err))
        {
            drop_fresh();
            return false;
        }
        const std::string ln = l.name;
        if (names.count(ln) || (policy == fp_append && s.libs.count(ln)))
        {
            err = load_words ? "ERR Library '" + l.name + "' already exists"
                             : "ERR Library " + l.name + " already exists";
            drop_fresh();
            return false;
        }
        l.code = code;
        std::string why;
        if (!eng.load_library(code, l.fns, why))
        {
            err = "ERR " + why;
            drop_fresh();
            return false;
        }
        names.insert(ln);
        if (name) *name = l.name;
        fresh.push_back(std::move(l));
    }
    std::set<std::string> taken;
    if (policy != fp_flush)
        for (const auto& [ln, l] : s.libs)
            if (!(policy == fp_replace && names.count(ln)))
                for (const auto& f : l.fns) taken.insert(lower(f.name));
    for (const fn_lib& l : fresh)
        for (const auto& f : l.fns)
            if (!taken.insert(lower(f.name)).second)
            {
                err = "ERR Function " + f.name + " already exists";
                drop_fresh();
                return false;
            }
    const auto drop_lib = [&](fn_lib& l) {
        for (const auto& f : l.fns) eng.drop_function(f.ref);
    };
    if (policy == fp_flush)
    {
        for (auto& [ln, l] : s.libs) drop_lib(l);
        s.libs.clear();
    }
    for (fn_lib& l : fresh)
    {
        const std::string ln = l.name;
        if (auto it = s.libs.find(ln); it != s.libs.end())
        {
            drop_lib(it->second);
            s.libs.erase(it);
        }
        s.libs.emplace(ln, std::move(l));
    }
    fs_reindex(s);
    fs_save(ci);
    return true;
}

void core_c::function(ext_ctx& c)
{
    cache_instance& ci = c.ci;
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "function")) return;
    const auto syntax_sub = [&] {
        std::string m = "ERR unknown subcommand or wrong number of arguments for '";
        m.append(sub);
        m += "'. Try FUNCTION HELP.";
        c.out.err(m);
    };
    if (ieq(sub, "help")) return help(c, "function");
    if (ieq(sub, "kill")) return c.out.err("NOTBUSY No scripts in execution right now.");
    core_state& s = fs(ci);
    if (ieq(sub, "stats"))
    {
        size_t nf = 0;
        for (const auto& [ln, l] : s.libs) nf += l.fns.size();
        c.out.map(2);
        c.out.bulk("running_script");
        c.out.null();
        c.out.bulk("engines");
        c.out.map(1);
        c.out.bulk("LUA");
        c.out.map(2);
        c.out.bulk("libraries_count");
        c.out.integer(static_cast<int64_t>(s.libs.size()));
        c.out.bulk("functions_count");
        c.out.integer(static_cast<int64_t>(nf));
        return;
    }
    if (ieq(sub, "list"))
    {
        bool code = false;
        bool has_pat = false;
        std::string pat;
        for (int i = 2; i < c.n; ++i)
        {
            if (!code && ieq(c.a[i], "withcode")) { code = true; continue; }
            if (!has_pat && ieq(c.a[i], "libraryname"))
            {
                if (i >= c.n - 1) return c.out.err("ERR library name argument was not given");
                pat = lower(c.a[++i]);
                has_pat = true;
                continue;
            }
            return c.out.err("ERR Unknown argument " + std::string(c.a[i]));
        }
        std::vector<const fn_lib*> shown;
        for (const auto& [ln, l] : s.libs)
            if (!has_pat || socketley::glob_match(pat, lower(ln))) shown.push_back(&l);
        c.out.arr(shown.size());
        static constexpr std::pair<uint32_t, std::string_view> fl[] = {
            {sf_no_writes, "no-writes"}, {sf_allow_oom, "allow-oom"}, {sf_allow_stale, "allow-stale"},
            {sf_no_cluster, "no-cluster"}, {sf_allow_cross_slot, "allow-cross-slot-keys"}};
        for (const fn_lib* l : shown)
        {
            c.out.map(code ? 4 : 3);
            c.out.bulk("library_name");
            c.out.bulk(l->name);
            c.out.bulk("engine");
            c.out.bulk("LUA");
            c.out.bulk("functions");
            c.out.arr(l->fns.size());
            for (const auto& f : l->fns)
            {
                c.out.map(3);
                c.out.bulk("name");
                c.out.bulk(f.name);
                c.out.bulk("description");
                if (f.desc.empty()) c.out.null();
                else c.out.bulk(f.desc);
                c.out.bulk("flags");
                size_t k = 0;
                for (const auto& [b, n] : fl)
                    if (f.flags & b) ++k;
                c.out.set(k);
                for (const auto& [b, n] : fl)
                    if (f.flags & b) c.out.bulk(n);
            }
            if (code)
            {
                c.out.bulk("library_code");
                c.out.bulk(l->code);
            }
        }
        return;
    }
    if (ieq(sub, "dump")) return c.out.bulk(fn_dump(s.libs));
    // What changes the libraries: refused on a follower, sent to the followers and the journal when done.
    if (!ieq(sub, "load") && !ieq(sub, "delete") && !ieq(sub, "flush") && !ieq(sub, "restore"))
        return unknown_sub(c, "function");
    if (c.readonly_refused()) return;
    // LOAD and RESTORE add memory, which a client is refused past maxmemory as Redis refuses it.
    if ((ieq(sub, "load") || ieq(sub, "restore")) && c.conn && c.conn->fd >= 0 &&
        !c.st.check_memory(c.a[c.n - 1].size()))
        return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
    if (ieq(sub, "load"))
    {
        bool replace = false;
        if (c.n == 4)
        {
            if (!ieq(c.a[2], "replace")) return c.out.err("ERR Unknown option given: " + std::string(c.a[2]));
            replace = true;
        }
        else if (c.n != 3) return c.out.err("ERR Unknown option given: " + std::string(c.a[2]));
        std::string err, name;
        if (!fs_install(ci, {std::string(c.a[c.n - 1])}, replace ? fp_replace : fp_append, true, err, &name))
            return c.out.err(err);
        c.repl_key("");
        return c.out.bulk(name);
    }
    if (ieq(sub, "delete"))
    {
        auto it = s.libs.find(std::string(c.a[2]));
        if (it == s.libs.end()) return c.out.err("ERR Library not found");
        for (const auto& f : it->second.fns) ci.m_scripts.drop_function(f.ref);
        s.libs.erase(it);
        fs_reindex(s);
        fs_save(ci);
        c.repl_key("");
        return c.out.ok();
    }
    if (ieq(sub, "flush"))
    {
        if (c.n > 3) return syntax_sub();
        if (c.n == 3 && !ieq(c.a[2], "sync") && !ieq(c.a[2], "async"))
            return c.out.err("ERR FUNCTION FLUSH only supports SYNC|ASYNC option");
        std::string err;
        fs_install(ci, {}, fp_flush, false, err, nullptr);
        c.repl_key("");
        return c.out.ok();
    }
    // RESTORE payload [FLUSH|APPEND|REPLACE].
    if (c.n > 4) return syntax_sub();
    int policy = fp_append;
    if (c.n == 4)
    {
        if (ieq(c.a[3], "flush")) policy = fp_flush;
        else if (ieq(c.a[3], "append")) policy = fp_append;
        else if (ieq(c.a[3], "replace")) policy = fp_replace;
        else return c.out.err("ERR Wrong restore policy given, value should be either FLUSH, APPEND or REPLACE.");
    }
    std::vector<std::string> codes;
    if (!fn_undump(c.a[2], codes)) return c.out.err("ERR DUMP payload version or checksum are wrong");
    std::string err;
    if (!fs_install(ci, codes, policy, false, err, nullptr)) return c.out.err(err);
    c.repl_key("");
    c.out.ok();
}

void core_c::fcall(ext_ctx& c, bool ro)
{
    cache_instance& ci = c.ci;
    client_connection* conn = c.conn;
    int64_t nkeys = 0;
    if (!pi64(c.a[2], nkeys)) return c.out.err("ERR Bad number of keys provided");
    if (nkeys > c.n - 3) return c.out.err("ERR Number of keys can't be greater than number of args");
    if (nkeys < 0) return c.out.err("ERR Number of keys can't be negative");
    core_state& s = fs(ci);
    auto it = s.fns.find(lower(c.a[1]));
    if (it == s.fns.end()) return c.out.err("ERR Function not found");
    const auto& f = s.libs.at(it->second.first).fns[it->second.second];
    if (ro && !(f.flags & sf_no_writes))
        return c.out.err("ERR Can not execute a script with write flag using *_ro command.");
    const std::span<const std::string_view> keys(c.a + 3, static_cast<size_t>(nkeys));
    const std::span<const std::string_view> argv(c.a + 3 + nkeys, static_cast<size_t>(c.n - 3 - nkeys));
    std::string& rb = c.out.b;
    std::string err;
    const bool was_exec = conn->in_exec;
    const bool was_running = s.running, was_ro = s.run_ro;
    s.running = true;
    s.run_ro = ro || (f.flags & sf_no_writes);
    ci.xs().script_check = s.acl_on || s.run_ro;
    conn->in_exec = true;
    ++ci.m_script_depth;
    const int ref = f.ref;
    const std::string fname = f.name;
    const bool okrun = ci.m_scripts.call_function(
        ref, fname, keys, argv,
        [&ci, conn](std::span<std::string_view> a, std::string& reply) { ci.script_command(conn, a, reply); }, rb,
        err);
    --ci.m_script_depth;
    conn->in_exec = was_exec;
    s.running = was_running;
    s.run_ro = was_ro;
    ci.xs().script_check = s.acl_on || s.run_ro;
    if (okrun) return;
    static constexpr std::string_view codes[] = {"ERR ", "WRONGTYPE ", "NOSCRIPT ", "CROSSSLOT ", "MOVED ",
                                                 "NOPROTO ", "OOM ", "BUSYGROUP ", "NOTBUSY ", "NOGROUP ", "NOPERM "};
    for (const auto& code : codes)
        if (err.compare(0, code.size(), code) == 0) return c.out.err(err);
    c.out.err("ERR " + err);
}

#endif

// EVAL_RO and EVALSHA_RO: the core's EVAL, told the script may not write.
void core_c::eval_ro(ext_ctx& c)
{
#ifndef SOCKETLEY_NO_LUA
    core_state& s = cs(c.ci);
    std::vector<std::string_view> v(c.a, c.a + c.n);
    v[0] = ieq(c.a[0], "eval_ro") ? "eval" : "evalsha";
    s.ro_next = true;
    const uint64_t cmds = c.conn->cl_cmds;
    c.ci.process_resp_command_local(c.conn, v.data(), c.n, fnv1a(v[0]));
    c.conn->cl_cmds = cmds;
    c.conn->cl_cmd = fnv1a_lower(c.a[0]);
    s.ro_next = false;
#else
    c.out.err("ERR this build has no Lua");
#endif
}

// Before the core's EVAL runs a script: its shebang read, EVAL_RO's promise kept, the script's checks armed.
bool core_c::script_begin(cache_instance& ci, client_connection*, std::string_view body, std::string& rb)
{
    core_state& s = cs(ci);
    const bool ro = s.ro_next;
    s.ro_next = false;
    uint32_t flags = 0;
    std::string err;
    if (!parse_eval_shebang(body, flags, err))
    {
        resp::encode_error_code_into(rb, err);
        return false;
    }
    if (ro && !(flags & sf_compat) && !(flags & sf_no_writes))
    {
        resp::encode_error_code_into(rb, "ERR Can not execute a script with write flag using *_ro command.");
        return false;
    }
#ifndef SOCKETLEY_NO_LUA
    s.running = true;
    s.run_ro = ro || (flags & sf_no_writes);
#endif
    ci.xs().script_check = s.acl_on || ro || (flags & sf_no_writes);
    return true;
}

void core_c::script_end(cache_instance& ci)
{
    core_state& s = cs(ci);
#ifndef SOCKETLEY_NO_LUA
    s.running = false;
    s.run_ro = false;
#endif
    ci.xs().script_check = s.acl_on;
}

// A command a script calls while its checks are armed: a write from a read-only script, or one the ACL denies.
bool core_c::script_refuses(cache_instance& ci, client_connection* conn, std::string_view* a, int n, std::string& rb)
{
    core_state& s = cs(ci);
    const int idx = resolve(a, n);
    if (idx < 0 || !arity_fits(idx, n)) return false;
#ifndef SOCKETLEY_NO_LUA
    if (s.run_ro && (metas()[static_cast<size_t>(idx)].flags & (mf_write | mf_may_replicate)))
    {
        resp::encode_error_code_into(rb, "ERR Write commands are not allowed from read-only scripts.");
        return true;
    }
#endif
    if (!s.acl_on) return false;
    const acl_user* u = user_of(ci, conn);
    if (!u) return false;
    int pos = 0;
    const int r = user_check(*u, idx, a, n, pos);
    if (r == ar_ok) return false;
    log_denial(ci, conn, r, "lua", r == ar_cmd ? metas()[static_cast<size_t>(idx)].full : std::string(a[pos]), u->name);
    std::string m = "NOPERM ";
    m += acl_error(r, *u, idx, a[pos], false);
    resp::encode_error_code_into(rb, m);
    return true;
}

bool core_c::script_ro_by_body(cache_instance& ci, std::string_view cmd, std::string_view arg)
{
    uint32_t flags = 0;
    std::string err;
#ifndef SOCKETLEY_NO_LUA
    if (cmd == "fcall")
    {
        core_state& s = fs(ci);
        auto it = s.fns.find(lower(arg));
        return it != s.fns.end() && (s.libs.at(it->second.first).fns[it->second.second].flags & sf_no_writes);
    }
    if (cmd == "evalsha")
    {
        const std::string* body = ci.m_scripts.body_of(lower(arg));
        return body && parse_eval_shebang(*body, flags, err) && (flags & sf_no_writes);
    }
#else
    (void)ci;
    if (cmd != "eval") return false;
#endif
    return parse_eval_shebang(arg, flags, err) && (flags & sf_no_writes);
}

void core_c::script(ext_ctx& c)
{
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "script")) return;
    if (ieq(sub, "help")) return help(c, "script");
    if (ieq(sub, "kill")) return c.out.err("NOTBUSY No scripts in execution right now.");
#ifndef SOCKETLEY_NO_LUA
    auto& eng = c.ci.m_scripts;
    if (ieq(sub, "load"))
    {
        uint32_t flags = 0;
        std::string err;
        if (!parse_eval_shebang(c.a[2], flags, err)) return c.out.err(err);
        std::string why;
        const std::string sha = eng.load(c.a[2], why);
        if (sha.empty()) return c.out.err("ERR " + why);
        return c.out.bulk(sha);
    }
    if (ieq(sub, "exists"))
    {
        c.out.arr(static_cast<size_t>(c.n - 2));
        for (int i = 2; i < c.n; ++i) c.out.integer(eng.known(lower(c.a[i])) ? 1 : 0);
        return;
    }
    if (ieq(sub, "flush"))
    {
        if (c.n > 3 || (c.n == 3 && !ieq(c.a[2], "sync") && !ieq(c.a[2], "async")))
            return c.out.err("ERR SCRIPT FLUSH only support SYNC|ASYNC option");
        eng.flush();
        return c.out.ok();
    }
#endif
    if (ieq(sub, "debug"))
    {
        if (ieq(c.a[2], "no")) return c.out.ok();
        if (ieq(c.a[2], "yes") || ieq(c.a[2], "sync"))
            return c.out.err("ERR SCRIPT DEBUG is not supported by this cache: its scripts run inside the event loop");
        return c.out.err("ERR Use SCRIPT DEBUG YES/SYNC/NO");
    }
    unknown_sub(c, "script");
}

// ─── HOTKEYS ───────────────────────────────────────────────────────────────

namespace
{

void rusage_ms(int64_t& user, int64_t& sys)
{
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    user = static_cast<int64_t>(ru.ru_utime.tv_sec) * 1000 + ru.ru_utime.tv_usec / 1000;
    sys = static_cast<int64_t>(ru.ru_stime.tv_sec) * 1000 + ru.ru_stime.tv_usec / 1000;
}

// A key map kept to a bound: past it, the smaller half goes.
void hot_trim(std::unordered_map<std::string, uint64_t>& m, size_t k)
{
    const size_t cap = std::max<size_t>(4096, k * 64);
    if (m.size() <= cap) return;
    std::vector<uint64_t> v;
    v.reserve(m.size());
    for (const auto& [key, n] : m) v.push_back(n);
    std::nth_element(v.begin(), v.begin() + static_cast<long>(v.size() / 2), v.end());
    const uint64_t cut = v[v.size() / 2];
    for (auto it = m.begin(); it != m.end();)
        it = it->second < cut ? m.erase(it) : std::next(it);
}

}   // namespace

void core_c::hotkeys(ext_ctx& c)
{
    cache_instance& ci = c.ci;
    ext_state& x = ci.xs();
    core_state& s = cs(ci);
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "hotkeys")) return;
    const int64_t now = wall_ms();
    // A session with a duration ends by itself.
    if (x.hot_on && s.hot_duration_ms > 0 && now - x.hot_started_ms >= s.hot_duration_ms)
    {
        x.hot_on = false;
        s.hot_stopped_ms = x.hot_started_ms + s.hot_duration_ms;
        rusage_ms(s.ru_user1, s.ru_sys1);
        ci.ext_hooks_update();
    }
    if (ieq(sub, "help")) return help(c, "hotkeys");
    if (ieq(sub, "start"))
    {
        if (x.hot_on) return c.out.err("ERR hotkey tracking session already in progress");
        bool cpu = false, net = false, metrics = false;
        int64_t k = 10, duration = 0, sample = 1;
        for (int i = 2; i < c.n; ++i)
        {
            const bool more = i + 1 < c.n;
            if (ieq(c.a[i], "metrics") && more && !metrics)
            {
                int64_t m = 0;
                if (!pi64(c.a[i + 1], m) || m <= 0 || m > 2)
                    return c.out.err("ERR METRICS count must be > 0 and <= 2");
                if (i + 2 + m > c.n)
                    return c.out.err("ERR METRICS count does not match number of metric types provided");
                bool any = false;
                for (int j = 0; j < m; ++j)
                {
                    const std::string_view t = c.a[i + 2 + j];
                    if (ieq(t, "cpu"))
                    {
                        if (cpu) return c.out.err("ERR METRICS CPU defined more than once!");
                        cpu = any = true;
                    }
                    else if (ieq(t, "net"))
                    {
                        if (net) return c.out.err("ERR METRICS NET defined more than once!");
                        net = any = true;
                    }
                }
                if (!any) return c.out.err("ERR METRICS no valid metrics passed. Supported: CPU|NET");
                metrics = true;
                i += 1 + static_cast<int>(m);
            }
            else if (ieq(c.a[i], "count") && more)
            {
                if (!pi64(c.a[i + 1], k) || k < 1 || k > 64) return c.out.err("ERR COUNT must be between 1 and 64");
                ++i;
            }
            else if (ieq(c.a[i], "duration") && more)
            {
                if (!pi64(c.a[i + 1], duration) || duration < 0 || duration > 1000000)
                    return c.out.err("ERR DURATION must be between 0 and 1000000");
                ++i;
            }
            else if (ieq(c.a[i], "sample") && more)
            {
                if (!pi64(c.a[i + 1], sample) || sample <= 0) return c.out.err("ERR SAMPLE ratio must be positive");
                ++i;
            }
            else if (ieq(c.a[i], "slots") && more)
                return c.out.err("ERR SLOTS parameter cannot be used in non-cluster mode");
            else
                return c.out.syntax();
        }
        if (!metrics) return c.out.err("ERR METRICS parameter is required");
        x.hot_cpu.clear();
        x.hot_net.clear();
        x.hot_on = true;
        x.hot_cpu_on = cpu;
        x.hot_net_on = net;
        x.hot_k = static_cast<uint64_t>(k);
        x.hot_started_ms = now;
        s.hot_session = true;
        s.hot_sample = sample;
        s.hot_duration_ms = duration * 1000;
        s.hot_stopped_ms = 0;
        s.hot_all_us = s.hot_all_net = 0;
        rusage_ms(s.ru_user0, s.ru_sys0);
        ci.ext_hooks_update();
        return c.out.ok();
    }
    if (ieq(sub, "stop"))
    {
        if (!x.hot_on) return c.out.null();
        x.hot_on = false;
        s.hot_stopped_ms = now;
        rusage_ms(s.ru_user1, s.ru_sys1);
        ci.ext_hooks_update();
        return c.out.ok();
    }
    if (ieq(sub, "reset"))
    {
        if (x.hot_on) return c.out.err("ERR hotkey tracking session in progress, stop tracking first");
        x.hot_cpu.clear();
        x.hot_net.clear();
        s.hot_session = false;
        return c.out.ok();
    }
    if (ieq(sub, "get"))
    {
        if (!s.hot_session) return c.out.null();
        int64_t u1 = s.ru_user1, s1 = s.ru_sys1;
        if (x.hot_on) rusage_ms(u1, s1);
        const auto top = [&](const std::unordered_map<std::string, uint64_t>& m) {
            std::vector<std::pair<uint64_t, std::string_view>> v;
            v.reserve(m.size());
            for (const auto& [key, n] : m) v.emplace_back(n, key);
            const size_t k = std::min<size_t>(v.size(), x.hot_k);
            std::partial_sort(v.begin(), v.begin() + static_cast<long>(k), v.end(),
                              [](const auto& a, const auto& b)
                              { return a.first > b.first || (a.first == b.first && a.second < b.second); });
            v.resize(k);
            return v;
        };
        const size_t fields = 5 + (x.hot_cpu_on ? 4 : 0) + (x.hot_net_on ? 3 : 0);
        c.out.arr(1);
        c.out.map(fields);
        c.out.bulk("tracking-active");
        c.out.integer(x.hot_on ? 1 : 0);
        c.out.bulk("sample-ratio");
        c.out.integer(s.hot_sample);
        c.out.bulk("selected-slots");
        c.out.arr(1);
        c.out.arr(2);
        c.out.integer(0);
        c.out.integer(16383);
        if (x.hot_cpu_on)
        {
            c.out.bulk("all-commands-all-slots-us");
            c.out.integer(static_cast<int64_t>(s.hot_all_us));
        }
        if (x.hot_net_on)
        {
            c.out.bulk("net-bytes-all-commands-all-slots");
            c.out.integer(static_cast<int64_t>(s.hot_all_net));
        }
        c.out.bulk("collection-start-time-unix-ms");
        c.out.integer(x.hot_started_ms);
        c.out.bulk("collection-duration-ms");
        c.out.integer((x.hot_on ? now : s.hot_stopped_ms) - x.hot_started_ms);
        if (x.hot_cpu_on)
        {
            c.out.bulk("total-cpu-time-user-ms");
            c.out.integer(u1 - s.ru_user0);
            c.out.bulk("total-cpu-time-sys-ms");
            c.out.integer(s1 - s.ru_sys0);
        }
        if (x.hot_net_on)
        {
            c.out.bulk("total-net-bytes");
            c.out.integer(static_cast<int64_t>(s.hot_all_net));
        }
        if (x.hot_cpu_on)
        {
            const auto v = top(x.hot_cpu);
            c.out.bulk("by-cpu-time-us");
            c.out.arr(2 * v.size());
            for (const auto& [n, key] : v)
            {
                c.out.bulk(key);
                c.out.integer(static_cast<int64_t>(n));
            }
        }
        if (x.hot_net_on)
        {
            const auto v = top(x.hot_net);
            c.out.bulk("by-net-bytes");
            c.out.arr(2 * v.size());
            for (const auto& [n, key] : v)
            {
                c.out.bulk(key);
                c.out.integer(static_cast<int64_t>(n));
            }
        }
        return;
    }
    unknown_sub(c, "hotkeys");
}

// What HOTKEYS needs of a command before it runs: the keys it names and its size on the wire.
void core_c_hot_keys(const std::string_view* args, int argc, std::vector<std::string>& keys, uint64_t& in_bytes)
{
    in_bytes = 1 + std::to_string(argc).size() + 2;
    for (int i = 0; i < argc; ++i) in_bytes += 1 + std::to_string(args[i].size()).size() + 2 + args[i].size() + 2;
    if (fnv1a_lower(args[0]) == fnv1a("hotkeys")) return;
    std::vector<std::string_view> found;
    cache_spec_keys(args, argc, found, false);
    for (const auto k : found) keys.emplace_back(k);
}

// One command seen while HOTKEYS tracks: its time and its bytes, in and out, to each key it named.
void core_c::hot(cache_instance& ci, const std::vector<std::string>& keys, uint64_t net, uint64_t us)
{
    ext_state& x = *ci.m_xs;
    core_state& s = cs(ci);
    if (s.hot_duration_ms > 0 && wall_ms() - x.hot_started_ms >= s.hot_duration_ms)
    {
        x.hot_on = false;
        s.hot_stopped_ms = x.hot_started_ms + s.hot_duration_ms;
        rusage_ms(s.ru_user1, s.ru_sys1);
        ci.ext_hooks_update();
        return;
    }
    s.hot_all_us += us;
    s.hot_all_net += net;
    if (keys.empty()) return;
    if (s.hot_sample > 1 && (std::rand() % s.hot_sample) != 0) return;
    for (const std::string& k : keys)
    {
        if (x.hot_cpu_on) x.hot_cpu[k] += us;
        if (x.hot_net_on) x.hot_net[k] += net;
    }
    hot_trim(x.hot_cpu, x.hot_k);
    hot_trim(x.hot_net, x.hot_k);
}

// ─── CLUSTER's remaining subcommands ───────────────────────────────────────

void core_c::cluster(ext_ctx& c)
{
    cache_instance& ci = c.ci;
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "cluster")) return;
    if (ieq(sub, "help")) return help(c, "cluster");
    // The nodes as emit_cluster presents them: a shard each on --cluster ports, the shared port one more.
    const uint32_t nodes = ci.m_cluster_ports ? ci.m_shard_n : 1;
    const bool shared = ci.m_cluster_ports && !c.conn->cluster_port;
    const uint32_t me = !ci.m_cluster_ports ? 0 : shared ? nodes : ci.m_shard_i;
    const auto known = [&](std::string_view id) {
        for (uint32_t i = 0; i <= nodes; ++i)
            if (ci.cluster_node_id(i) == id) return true;
        return false;
    };
    const auto owns = [&](int64_t slot) {
        return nodes <= 1 || me >= nodes || cache_shard_of_slot(static_cast<uint32_t>(slot), nodes) == me;
    };
    if (ieq(sub, "myshardid")) return c.out.bulk(ci.cluster_node_id(me));
    if (ieq(sub, "links")) return c.out.arr(0);
    if (ieq(sub, "replicas") || ieq(sub, "slaves") || ieq(sub, "count-failure-reports"))
    {
        if (!known(c.a[2])) return c.out.err("ERR Unknown node " + std::string(c.a[2]));
        if (ieq(sub, "count-failure-reports")) return c.out.integer(0);
        return c.out.arr(0);
    }
    if (ieq(sub, "getkeysinslot"))
    {
        int64_t slot = 0, count = 0;
        if (!pi64(c.a[2], slot) || !pi64(c.a[3], count)) return c.out.not_int();
        if (slot < 0 || slot >= static_cast<int64_t>(cache_slot_count) || count < 0)
            return c.out.err("ERR Invalid slot or number of keys");
        std::vector<std::string_view> all, hit;
        ci.m_store.keys("*", all);
        for (const auto& k : all)
            if (static_cast<int64_t>(hit.size()) < count && cache_slot_of(k) == static_cast<uint32_t>(slot))
                hit.push_back(k);
        c.out.arr(hit.size());
        for (const auto& k : hit) c.out.bulk(k);
        return;
    }
    if (ieq(sub, "slot-stats"))
    {
        int64_t lo = 0, hi = static_cast<int64_t>(cache_slot_count) - 1, limit = static_cast<int64_t>(cache_slot_count);
        bool by_count = false, desc = true;
        if (ieq(c.a[2], "slotsrange") && c.n == 5)
        {
            if (!pi64(c.a[3], lo) || !pi64(c.a[4], hi) || lo < 0 || hi < 0 ||
                lo >= static_cast<int64_t>(cache_slot_count) || hi >= static_cast<int64_t>(cache_slot_count))
                return c.out.err("ERR Invalid or out of range slot.");
            if (lo > hi)
                return c.out.err("ERR Start slot number " + std::to_string(lo) + " is greater than end slot number " +
                                 std::to_string(hi) + ".");
        }
        else if (ieq(c.a[2], "orderby") && c.n >= 4)
        {
            if (!ieq(c.a[3], "key-count")) return c.out.err("ERR Unrecognized sort metric for ORDERBY.");
            by_count = true;
            for (int i = 4; i < c.n; ++i)
            {
                if (ieq(c.a[i], "limit") && i + 1 < c.n)
                {
                    if (!pi64(c.a[++i], limit) || limit < 1 || limit > static_cast<int64_t>(cache_slot_count))
                        return c.out.err("ERR Limit has to lie in between 1 and 16384 (maximum number of slots).");
                }
                else if (ieq(c.a[i], "asc")) desc = false;
                else if (ieq(c.a[i], "desc")) desc = true;
                else return c.out.syntax();
            }
        }
        else return c.out.syntax();
        std::vector<std::string_view> all;
        ci.m_store.keys("*", all);
        std::vector<int64_t> counts(cache_slot_count, 0);
        for (const auto& k : all) ++counts[cache_slot_of(k)];
        std::vector<std::pair<int64_t, int64_t>> rows;
        for (int64_t sl = lo; sl <= hi; ++sl)
            if (owns(sl)) rows.emplace_back(sl, counts[static_cast<size_t>(sl)]);
        if (by_count)
        {
            std::stable_sort(rows.begin(), rows.end(), [desc](const auto& a, const auto& b) {
                return desc ? a.second > b.second : a.second < b.second;
            });
            if (static_cast<int64_t>(rows.size()) > limit) rows.resize(static_cast<size_t>(limit));
        }
        c.out.arr(rows.size());
        for (const auto& [sl, n] : rows)
        {
            c.out.arr(2);
            c.out.integer(sl);
            c.out.map(1);
            c.out.bulk("key-count");
            c.out.integer(n);
        }
        return;
    }
    ci.emit_cluster(c.conn, sub, c.n >= 3 ? c.a[2] : std::string_view{}, true);
}

// ─── BACKUP, on the dump ───────────────────────────────────────────────────

void core_c::backup(ext_ctx& c)
{
    cache_instance& ci = c.ci;
    core_state& s = cs(ci);
    const std::string_view sub = c.a[1];
    if (sub_arity(c, "backup")) return;
    if (ieq(sub, "help")) return help(c, "backup");
    if (ieq(sub, "status"))
    {
        c.out.map(4);
        c.out.bulk("state");
        c.out.bulk(s.backup_state);
        c.out.bulk("error");
        c.out.bulk("");
        c.out.bulk("start_time");
        c.out.integer(s.backup_start);
        c.out.bulk("end_time");
        c.out.integer(s.backup_end);
        return;
    }
    if (ieq(sub, "list"))
    {
        c.out.arr(s.backup_files.size());
        for (const auto& f : s.backup_files) c.out.bulk(f.substr(f.rfind('/') + 1));
        return;
    }
    const auto remove_files = [&] {
        for (const auto& f : s.backup_files) ::unlink(f.c_str());
        s.backup_files.clear();
    };
    if (ieq(sub, "start"))
    {
        if (s.backup_state != "idle") return c.out.err("ERR Backup is in progress");
        // The base is the dump this cache writes, beside its --persistent file in a directory of its own.
        const std::string& path = ci.m_persistent_path;
        if (path.empty())
            return c.out.err("ERR BACKUP needs a cache with a --persistent path, the backup is written beside it");
        const size_t slash = path.rfind('/');
        const std::string dir = (slash == std::string::npos ? std::string(".") : path.substr(0, slash)) + "/backupdir";
        ::mkdir(dir.c_str(), 0700);
        const int64_t now = wall_ms() / 1000;
        const std::string base = dir + "/backup-" + std::to_string(now) + "-" + std::to_string(ci.m_shard_i) + ".base";
        if (!ci.m_store.save(base)) return c.out.err("ERR Backup failed: the base could not be written");
        s.backup_files = {base};
        if (!ci.m_store.functions_blob.empty()) s.backup_files.push_back(base + ".functions");
        s.backup_state = "incrementing";
        s.backup_start = now;
        s.backup_end = 0;
        return c.out.ok();
    }
    if (ieq(sub, "seal"))
    {
        if (s.backup_state != "incrementing")
            return c.out.err("ERR No backup ready to seal (must be in the incrementing state)");
        // The increment since the base is the keyspace now: written as the base was, and the manifest names both.
        const std::string& base = s.backup_files.front();
        const std::string incr = base.substr(0, base.size() - 5) + ".incr";
        if (!ci.m_store.save(incr)) return c.out.err("ERR Backup failed: the increment could not be written");
        s.backup_files.push_back(incr);
        if (!ci.m_store.functions_blob.empty()) s.backup_files.push_back(incr + ".functions");
        const std::string manifest = base.substr(0, base.size() - 5) + ".manifest";
        if (FILE* f = std::fopen(manifest.c_str(), "w"))
        {
            for (const auto& p : s.backup_files) std::fprintf(f, "%s\n", p.substr(p.rfind('/') + 1).c_str());
            std::fclose(f);
        }
        s.backup_files.push_back(manifest);
        s.backup_state = "sealed";
        s.backup_end = wall_ms() / 1000;
        return c.out.ok();
    }
    if (ieq(sub, "abort"))
    {
        if (s.backup_state == "sealed") return c.out.err("ERR Backup is sealed, use BACKUP CLEANUP");
        remove_files();
        s.backup_state = "idle";
        s.backup_start = s.backup_end = 0;
        return c.out.ok();
    }
    if (ieq(sub, "cleanup"))
    {
        if (s.backup_state == "incrementing") return c.out.err("ERR Backup is in progress");
        remove_files();
        s.backup_state = "idle";
        s.backup_start = s.backup_end = 0;
        return c.out.ok();
    }
    unknown_sub(c, "backup");
}

// ─── the shards ────────────────────────────────────────────────────────────

// What every shard of a --shards cache must take: users, libraries, scripts, a pause.  Each runs it, shard 0 answers.
bool core_c::route(cache_instance& ci, client_connection* conn, uint32_t h, std::string_view* a, int n)
{
    if (ci.m_shard_n <= 1 || n < 2 || conn->cluster_port || !ci.can_cross(conn)) return false;
    const std::string_view sub = a[1];
    bool fan = false;
    cache_merge merge = cache_merge::single;
    // A command about one client goes to the shard holding it, the shard its id names.
    int64_t one = -1;
    if (h == fnv1a("client") && ieq(sub, "unblock") && n >= 3) socketley::parse_whole(a[2], one);
    if (h == fnv1a("client") && ieq(sub, "kill") && n >= 4 && n % 2 == 0)
        for (int i = 2; i + 1 < n; i += 2)
            if (ieq(a[i], "id")) socketley::parse_whole(a[i + 1], one);
    const uint32_t owner = one > 0 ? static_cast<uint32_t>(one % ci.m_shard_n) : ci.m_shard_i;
    switch (h)
    {
        case fnv1a("acl"):
            fan = ieq(sub, "setuser") || ieq(sub, "deluser");
            // Each shard logs the refusals it made: their logs are listed one after another, a refused count here.
            if (ieq(sub, "log") && (n == 2 || n == 3))
            {
                int64_t count = 0;
                if (n == 3 && ieq(a[2], "reset")) fan = true;
                else if (n == 2 || (socketley::parse_whole(a[2], count) && count >= 0))
                {
                    fan = true;
                    merge = cache_merge::key_list;
                }
            }
            break;
        case fnv1a("function"):
            fan = ieq(sub, "load") || ieq(sub, "delete") || ieq(sub, "flush") || ieq(sub, "restore");
            break;
        case fnv1a("script"): fan = ieq(sub, "load") || ieq(sub, "flush"); break;
        case fnv1a("client"): fan = ieq(sub, "pause") || ieq(sub, "unpause"); break;
        case fnv1a("hotkeys"): fan = ieq(sub, "start") || ieq(sub, "stop") || ieq(sub, "reset"); break;
        default: break;
    }
    if (!fan && owner == ci.m_shard_i) return false;
    std::string raw = "*" + std::to_string(n) + "\r\n";
    for (int i = 0; i < n; ++i)
    {
        raw += '$';
        raw += std::to_string(a[i].size());
        raw += "\r\n";
        raw.append(a[i]);
        raw += "\r\n";
    }
    if (!fan)
    {
        ci.route_part(conn, owner, ci.slot_open(conn, true, cache_merge::single, 1), 0, raw, true);
        return true;
    }
    const uint32_t slot = ci.slot_open(conn, true, merge, ci.m_shard_n);
    for (uint32_t sh = 0; sh < ci.m_shard_n; ++sh) ci.route_part(conn, sh, slot, sh, raw, true);
    return true;
}

// ─── the table and the doors ───────────────────────────────────────────────

namespace
{

void cmd_function(ext_ctx& c) { core_c::function(c); }
#ifndef SOCKETLEY_NO_LUA
void cmd_fcall(ext_ctx& c) { core_c::fcall(c, false); }
void cmd_fcall_ro(ext_ctx& c) { core_c::fcall(c, true); }
#else
void cmd_fcall(ext_ctx& c) { c.out.err("ERR this build has no Lua"); }
void cmd_fcall_ro(ext_ctx& c) { c.out.err("ERR this build has no Lua"); }
#endif
void cmd_eval_ro(ext_ctx& c) { core_c::eval_ro(c); }
void cmd_script(ext_ctx& c) { core_c::script(c); }
void cmd_hotkeys(ext_ctx& c) { core_c::hotkeys(c); }
void cmd_cluster(ext_ctx& c) { core_c::cluster(c); }
void cmd_backup(ext_ctx& c) { core_c::backup(c); }

// Redis's arity refusal before any of these runs, by the command table.
template <void (*F)(ext_ctx&)>
void checked(ext_ctx& c)
{
    const resp_command_info* i = cache_command_info(c.a[0]);
    if (i && !(i->arity >= 0 ? c.n == i->arity : c.n >= -i->arity)) return c.out.arity(c.a[0]);
    F(c);
}

constexpr ext_cmd core4_cmds[] = {
    {"client", checked<cmd_client>, xf_admin},
    {"auth", checked<cmd_auth>, xf_admin},
    {"hello", checked<cmd_hello>, xf_admin},
    {"acl", checked<cmd_acl>, xf_admin},
    {"function", checked<cmd_function>, xf_admin},
    {"fcall", checked<cmd_fcall>, 0},
    {"fcall_ro", checked<cmd_fcall_ro>, 0},
    {"eval_ro", checked<cmd_eval_ro>, 0},
    {"evalsha_ro", checked<cmd_eval_ro>, 0},
    {"script", checked<cmd_script>, xf_admin},
    {"hotkeys", checked<cmd_hotkeys>, xf_admin},
    {"cluster", checked<cmd_cluster>, xf_admin},
    {"backup", checked<cmd_backup>, xf_admin},
};

}   // namespace

ext_family ext_family_core4() { return {core4_cmds, std::size(core4_cmds)}; }

void core_c_connected(cache_instance& ci, client_connection* conn) { core_c::connected(ci, conn); }

bool core_c_script_refuses(cache_instance& ci, client_connection* conn, std::string_view* args, int argc,
                           std::string& rb)
{
    return core_c::script_refuses(ci, conn, args, argc, rb);
}

bool core_c_script_begin(cache_instance& ci, client_connection* conn, std::string_view body, std::string& rb)
{
    return core_c::script_begin(ci, conn, body, rb);
}

void core_c_script_end(cache_instance& ci) { core_c::script_end(ci); }

void core_c_hot(cache_instance& ci, const std::vector<std::string>& keys, uint64_t net_bytes, uint64_t us)
{
    core_c::hot(ci, keys, net_bytes, us);
}

bool core_c_route(cache_instance& ci, client_connection* conn, uint32_t h, std::string_view* args, int argc)
{
    return core_c::route(ci, conn, h, args, argc);
}

void core_c_paused_due(cache_instance& ci, uint64_t seq) { core_c::paused_due(ci, seq); }

// ─── what fuzz_cache_rules reaches ─────────────────────────────────────────

bool core_c_rules::acl_apply(const std::vector<std::string>& ops, std::string& described, std::string& err)
{
    acl_user u;
    for (const std::string& op : ops)
        if (const acl_err e = set_user(u, op); e != ae_ok)
        {
            err = acl_err_text(e);
            return false;
        }
    described = describe_user(u);
    return true;
}

bool core_c_rules::split_words(std::string_view s, std::vector<std::string>& out) { return split_quoted(s, out); }

bool core_c_rules::lib_header(std::string_view code, std::string& name, std::string& err)
{
    return parse_lib_header(code, name, err);
}

bool core_c_rules::eval_shebang(std::string_view body, uint32_t& flags, std::string& err)
{
    return parse_eval_shebang(body, flags, err);
}

std::string core_c_rules::fn_pack(const std::vector<std::string>& codes)
{
    std::string out;
    for (const std::string& c : codes) fn_add(out, c);
    fn_seal(out);
    return out;
}

bool core_c_rules::fn_unpack(std::string_view payload, std::vector<std::string>& codes)
{
    return fn_undump(payload, codes);
}
