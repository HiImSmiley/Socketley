#pragma once
// The values the store holds beside its six own types: Redis 8's JSON documents, time series, probabilistic sketches,
// vector sets and arrays, each a class of its family's file behind one interface, so the store keeps one more table
// and not one per type, and DEL, RENAME, COPY, TYPE, the dump, DUMP/RESTORE and a follower's first copy take them all
// the same way.  And the reply writer every new command answers through, which writes RESP3's own types where the
// connection asked for them, so a reply whose RESP3 form is not RESP2's reshaped (TS.INFO, VSIM WITHSCORES, FT.*) is
// written once, right.
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "resp_parser.h"
#include "../../shared/util/grisu2.h"

enum class ext_kind : uint8_t
{
    json = 1,
    timeseries = 2,
    bloom = 3,
    cuckoo = 4,
    cms = 5,
    topk = 6,
    tdigest = 7,
    vectorset = 8,
    array = 9,
    sugtrie = 10
};

class ext_object
{
public:
    virtual ~ext_object() = default;
    virtual ext_kind kind() const = 0;
    virtual std::unique_ptr<ext_object> clone() const = 0;
    // The heap it holds, as the store counts a value against --maxmemory.
    virtual size_t heap_bytes() const = 0;
    // Its whole state, read back by ext_deserialize; the format is the family's own and only ever grows at its end.
    virtual void serialize(std::string& out) const = 0;
    // The state as Redis saves it, for a DUMP and a follower's first copy: a t-digest's buffer merged, else as it is.
    virtual void serialize_saved(std::string& out) const { serialize(out); }
    // Its elements, as OBJECT and the store's counts read it.
    virtual size_t size() const { return 1; }
};

// A value of `k` from what serialize() wrote, null when the bytes are not one.
std::unique_ptr<ext_object> ext_deserialize(ext_kind k, std::string_view blob);
// What TYPE answers for it, as Redis 8's module types name themselves.
std::string_view ext_type_name(ext_kind k);
// The kind TYPE's name or SCAN's TYPE option names, 0 when none.
uint8_t ext_kind_of_name(std::string_view name);

// A value slot of the store's table: copied by a deep clone, as COPY needs.
struct ext_value
{
    std::unique_ptr<ext_object> p;

    ext_value() = default;
    explicit ext_value(std::unique_ptr<ext_object> o) : p(std::move(o)) {}
    ext_value(const ext_value& o) : p(o.p ? o.p->clone() : nullptr) {}
    ext_value& operator=(const ext_value& o)
    {
        if (this != &o) p = o.p ? o.p->clone() : nullptr;
        return *this;
    }
    ext_value(ext_value&&) noexcept            = default;
    ext_value& operator=(ext_value&&) noexcept = default;
    size_t size() const { return p ? p->size() : 0; }
    bool empty() const { return !p; }
    ext_kind kind() const { return p->kind(); }
};

// A double as Redis 8 writes one: an integral value within half of long long's range as that integer, otherwise its
// Grisu2 digits (shared/util/grisu2.h, Redis's fpconv), plain while the exponent is small and as d.ddde±x past it.
inline void ext_double_text(std::string& out, double v)
{
    if (std::isinf(v)) { out.append(v > 0 ? "inf" : "-inf"); return; }
    if (std::isnan(v)) { out.append("nan"); return; }
    if (v == 0) { out.append(std::signbit(v) ? "-0" : "0"); return; }
    constexpr double half = static_cast<double>(INT64_MAX / 2);
    if (v >= -half && v <= half && v == static_cast<double>(static_cast<long long>(v)))
    {
        out.append(std::to_string(static_cast<long long>(v)));
        return;
    }
    char dg[24];
    int k = 0;
    const int nd = socketley::grisu2::digits_of(v, dg, k);
    const std::string digits(dg, static_cast<size_t>(nd));
    const bool neg = std::signbit(v);
    const int e = k + nd - 1;
    const int ae = e < 0 ? -e : e;
    if (neg) out.push_back('-');
    if (k >= 0 && ae < nd + 7)
    {
        out.append(digits);
        out.append(static_cast<size_t>(k), '0');
    }
    else if (k < 0 && (k > -7 || ae < 4))
    {
        if (e >= 0)
        {
            out.append(digits, 0, static_cast<size_t>(e + 1));
            out.push_back('.');
            out.append(digits, static_cast<size_t>(e + 1), std::string::npos);
        }
        else
        {
            out.append("0.");
            out.append(static_cast<size_t>(-e - 1), '0');
            out.append(digits);
        }
    }
    else
    {
        out.push_back(digits[0]);
        if (nd > 1)
        {
            out.push_back('.');
            out.append(digits, 1, std::string::npos);
        }
        out.push_back('e');
        out.push_back(e < 0 ? '-' : '+');
        out.append(std::to_string(ae));
    }
}

// A reply, by the protocol the connection speaks.
struct rw
{
    std::string& b;
    bool r3;

    void ok() { b.append("+OK\r\n", 5); }
    void simple(std::string_view s) { resp::encode_simple_into(b, s); }
    // An error with its code, "ERR ..." or "WRONGTYPE ...".
    void err(std::string_view s) { resp::encode_error_code_into(b, s); }
    void integer(int64_t n) { resp::encode_integer_into(b, n); }
    void bulk(std::string_view s) { resp::encode_bulk_into(b, s); }
    void null() { b.append(r3 ? "_\r\n" : "$-1\r\n"); }
    void null_array() { b.append(r3 ? "_\r\n" : "*-1\r\n"); }
    void head(char t, size_t n)
    {
        char tmp[24];
        tmp[0] = t;
        char* e = std::to_chars(tmp + 1, tmp + sizeof tmp - 2, n).ptr;
        e[0] = '\r';
        e[1] = '\n';
        b.append(tmp, static_cast<size_t>(e + 2 - tmp));
    }
    void arr(size_t n) { head('*', n); }
    // A map of n pairs: RESP2's flat array of 2n.
    void map(size_t n) { head(r3 ? '%' : '*', r3 ? n : 2 * n); }
    void set(size_t n) { head(r3 ? '~' : '*', n); }
    // A double: RESP3's own, or RESP2's bulk string of its text.
    void dbl(double v)
    {
        std::string t;
        ext_double_text(t, v);
        if (r3) { b += ','; b += t; b.append("\r\n", 2); }
        else bulk(t);
    }
    // A double as some module commands answer it in RESP2: a simple string.
    void dbl_simple(double v)
    {
        std::string t;
        ext_double_text(t, v);
        if (r3) { b += ','; b += t; b.append("\r\n", 2); }
        else simple(t);
    }
    void boolean(bool v)
    {
        if (r3) b.append(v ? "#t\r\n" : "#f\r\n", 4);
        else integer(v ? 1 : 0);
    }
    void verbatim(std::string_view s)
    {
        if (!r3) { bulk(s); return; }
        head('=', s.size() + 4);
        b.append("txt:", 4);
        b.append(s);
        b.append("\r\n", 2);
    }
    void wrongtype() { err("WRONGTYPE Operation against a key holding the wrong kind of value"); }
    void arity(std::string_view cmd)
    {
        std::string m = "ERR wrong number of arguments for '";
        for (char c : cmd) m += static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
        m += "' command";
        err(m);
    }
    void syntax() { err("ERR syntax error"); }
    void not_int() { err("ERR value is not an integer or out of range"); }
    void not_float() { err("ERR value is not a valid float"); }
};

// Every command's metadata (resp_command_table.h), by name or "container|sub"; and the keys a command's arguments
// name by Redis's key specs, appended to `out` (with `writes_only` only those it may write).
#include <vector>
struct resp_command_info;
const resp_command_info* cache_command_info(std::string_view name);
// Redis's arity of the command whose lower-case name hashes to `h` (fnv1a), 0 when the table has no such command,
// and cache_arity_container for a command with subcommands.
inline constexpr int cache_arity_container = 0x0fffffff;
int cache_command_arity(uint32_t h);
// What the dispatcher asks of a command's hash once: its arity as cache_command_arity gives it, and whether
// cache_ext.cpp answers it (ext_owns), from one table so a command pays one probe for both.
struct cache_cmd_meta
{
    int arity;
    bool ext;
};
// A slot of that table: the hash, and the arity eight times over plus the direct key index (cache_direct_ki) and the
// ext bit, 0 in a slot nothing took.
struct cache_meta_slot
{
    uint32_t h;
    int32_t v;
};
inline constexpr uint32_t cache_meta_bits = 12;
// The table once built, and what builds it on the first command (cache_ext.cpp).
extern std::atomic<const cache_meta_slot*> cache_meta_slots;
[[gnu::cold, gnu::noinline]] const cache_meta_slot* cache_meta_build();
// The slot's word for `h` (arity eight times over plus the direct key index and the ext bit), inline, so the
// dispatcher's probe is a multiply, a load and a compare, with no call and no guard of a static.
inline int32_t cache_command_word(uint32_t h)
{
    const cache_meta_slot* t = cache_meta_slots.load(std::memory_order_acquire);
    if (__builtin_expect(t == nullptr, 0)) t = cache_meta_build();
    for (uint32_t i = (h * 0x9E3779B1u) >> (32 - cache_meta_bits);; i = (i + 1) & ((1u << cache_meta_bits) - 1))
    {
        const int32_t v = t[i].v;
        if (v == 0 || t[i].h == h) return v;
    }
}
inline cache_cmd_meta cache_command_meta(uint32_t h)
{
    const int32_t v = cache_command_word(h);
    return {v >> 3, (v & 1) != 0};
}
// The argument a sharded cache routes a command by when nothing but its one key decides where it runs, 0 when its
// verb takes the router's longer way (several keys, a transaction verb, a script, set algebra, a stream read).
inline int cache_direct_ki(int32_t word) { return (word >> 1) & 3; }
// Redis's refusal of a command whose count of arguments its entry, or its subcommand's, does not allow; false when
// the count is allowed or the table does not know it.
bool cache_arity_refused(std::string& rb, const std::string_view* args, int argc, bool inside = false);
// Redis's reply to a command given the wrong number of arguments, naming it in lower case.
// The resident set of this process in bytes, as /proc says.
uint64_t cache_rss_bytes();
void cache_arity_error(std::string& rb, std::string_view name);
struct resp_key_spec;
// The keys a command names, by Redis's key specs, and the spec each came from when `specs` is given; `bad` is set
// when a spec ran past the arguments, which COMMAND GETKEYS refuses where routing keeps the keys found before it.
void cache_spec_keys(const std::string_view* args, int argc, std::vector<std::string_view>& out, bool writes_only,
                     std::vector<const resp_key_spec*>* specs = nullptr, bool* bad = nullptr);
// RESTORE's last argument in a follower's and a journal's copy of a module type: keep what ties it to other keys.
inline constexpr std::string_view cache_restore_whole = "\x01whole";
// Whether Redis's table flags a command readonly (a container's subcommand by its own entry), which is what makes
// Redis remember the keys it names for a tracking client; a command the table lacks is asked of cache_is_read_only.
bool cache_flagged_readonly(const std::string_view* args, int argc);
// Whether Redis's table gives the command (or its subcommand) `flag`, as "denyoom"; false for a command it lacks.
bool cache_flagged(const std::string_view* args, int argc, std::string_view flag);
// The Redis version this cache answers as, in HELLO and INFO.
inline constexpr std::string_view cache_dialect_version = "8.12.2";
// The modules Redis 8 ships, which this cache answers for itself: their names and versions, as MODULE LIST and INFO
// give them.
inline const std::vector<std::pair<std::string_view, int64_t>>& cache_module_list()
{
    static const std::vector<std::pair<std::string_view, int64_t>> m = {
        {"timeseries", 81200}, {"search", 81201}, {"ReJSON", 81200}, {"vectorset", 1}, {"bf", 81200}};
    return m;
}
std::string cache_peer_addr(int fd, bool local);
