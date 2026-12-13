#pragma once
// The values the store holds beside its six own types: Redis 8's JSON documents, time series, probabilistic sketches,
// vector sets and arrays, each a class of its family's file behind one interface, so the store keeps one more table
// and not one per type, and DEL, RENAME, COPY, TYPE, the dump, DUMP/RESTORE and a follower's first copy take them all
// the same way.  And the reply writer every new command answers through, which writes RESP3's own types where the
// connection asked for them, so a reply whose RESP3 form is not RESP2's reshaped (TS.INFO, VSIM WITHSCORES, FT.*) is
// written once, right.
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

#include "resp_parser.h"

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
    array = 9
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

// A double as Redis 7+ writes one: the shortest digits that read back the same, inf and nan by name.
inline void ext_double_text(std::string& out, double v)
{
    if (std::isinf(v)) { out.append(v > 0 ? "inf" : "-inf"); return; }
    if (std::isnan(v)) { out.append("nan"); return; }
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v);
    out.append(buf, static_cast<size_t>(r.ptr - buf));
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
struct resp_key_spec;
// The keys a command names, by Redis's key specs, and the spec each came from when `specs` is given.
void cache_spec_keys(const std::string_view* args, int argc, std::vector<std::string_view>& out, bool writes_only,
                     std::vector<const resp_key_spec*>* specs = nullptr);
std::string cache_peer_addr(int fd, bool local);
