#pragma once
// A JSON document held to be read and edited in place, as Redis's JSON type keeps one: integers kept apart from
// floats (and an unsigned 64-bit integer apart from both), an object's members in the order they were added, an
// object searched by a hash index once it grows, and an array of numbers that may keep the narrower precision it was
// stored with (FPHA); its reader takes what serde_json takes and refuses the rest with serde_json's words and
// position; its writer writes numbers, escapes and the pretty layout as serde_json does.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::json
{

enum class jtype : uint8_t { null, boolean, integer, uinteger, real, string, array, object };

// The precision a homogeneous array of numbers is kept in, none for an array as read.
enum class jfloat : uint8_t { none = 0, bf16 = 1, f16 = 2, f32 = 3, f64 = 4 };

class jnode;
class jobject;
struct jarray;

class jnode
{
public:
    jnode() noexcept { m_u.i = 0; }
    ~jnode() { release(); }
    jnode(const jnode& o);
    jnode(jnode&& o) noexcept : m_t(o.m_t), m_u(o.m_u)
    {
        o.m_t = jtype::null;
        o.m_u.i = 0;
    }
    jnode& operator=(const jnode& o);
    jnode& operator=(jnode&& o) noexcept
    {
        if (this != &o)
        {
            release();
            m_t = o.m_t;
            m_u = o.m_u;
            o.m_t = jtype::null;
            o.m_u.i = 0;
        }
        return *this;
    }

    static jnode boolean(bool v);
    static jnode integer(int64_t v);
    // An unsigned value, kept as an integer when it fits one.
    static jnode uinteger(uint64_t v);
    static jnode real(double v);
    static jnode string(std::string_view v);
    static jnode string(std::string&& v);
    static jnode array();
    static jnode object();

    jtype type() const { return m_t; }
    bool is_null() const { return m_t == jtype::null; }
    bool is_bool() const { return m_t == jtype::boolean; }
    bool is_number() const { return m_t == jtype::integer || m_t == jtype::uinteger || m_t == jtype::real; }
    bool is_string() const { return m_t == jtype::string; }
    bool is_array() const { return m_t == jtype::array; }
    bool is_object() const { return m_t == jtype::object; }
    bool is_container() const { return m_t == jtype::array || m_t == jtype::object; }

    bool b() const { return m_u.b; }
    int64_t i() const { return m_u.i; }
    uint64_t u() const { return m_u.u; }
    double d() const { return m_u.d; }
    // A number's value as a double.
    double num() const
    {
        return m_t == jtype::integer ? static_cast<double>(m_u.i)
             : m_t == jtype::uinteger ? static_cast<double>(m_u.u) : m_u.d;
    }
    std::string& s() { return *m_u.s; }
    const std::string& s() const { return *m_u.s; }
    jarray& a() { return *m_u.a; }
    const jarray& a() const { return *m_u.a; }
    jobject& o() { return *m_u.o; }
    const jobject& o() const { return *m_u.o; }

    void set_bool(bool v) { release(); m_t = jtype::boolean; m_u.b = v; }
    void set_int(int64_t v) { release(); m_t = jtype::integer; m_u.i = v; }
    void set_real(double v) { release(); m_t = jtype::real; m_u.d = v; }

    // RedisJSON's type names: "integer" for an integer, "number" for a float.
    std::string_view type_name() const;

private:
    void release() noexcept;

    jtype m_t{jtype::null};
    union
    {
        bool b;
        int64_t i;
        uint64_t u;
        double d;
        std::string* s;
        jarray* a;
        jobject* o;
    } m_u;
};

struct jarray
{
    std::vector<jnode> items;
    jfloat fp{jfloat::none};
};

// An object's members in the order they came; removing one moves the last into its place, as RedisJSON's does.
class jobject
{
public:
    using member = std::pair<std::string, jnode>;
    static constexpr size_t npos = static_cast<size_t>(-1);

    size_t size() const { return m_m.size(); }
    bool empty() const { return m_m.empty(); }
    member& at(size_t i) { return m_m[i]; }
    const member& at(size_t i) const { return m_m[i]; }
    std::vector<member>::iterator begin() { return m_m.begin(); }
    std::vector<member>::iterator end() { return m_m.end(); }
    std::vector<member>::const_iterator begin() const { return m_m.begin(); }
    std::vector<member>::const_iterator end() const { return m_m.end(); }

    size_t find(std::string_view k) const;
    jnode* get(std::string_view k)
    {
        const size_t i = find(k);
        return i == npos ? nullptr : &m_m[i].second;
    }
    const jnode* get(std::string_view k) const
    {
        const size_t i = find(k);
        return i == npos ? nullptr : &m_m[i].second;
    }
    // The member `k` set to `v`: in its place when it is there, added last when not.
    jnode& put(std::string_view k, jnode v);
    // Added last; the caller knows `k` is not there.
    jnode& append(std::string k, jnode v);
    void erase_at(size_t i);
    bool erase(std::string_view k)
    {
        const size_t i = find(k);
        if (i == npos) return false;
        erase_at(i);
        return true;
    }
    void clear()
    {
        m_m.clear();
        m_ix.clear();
    }
    void reserve(size_t n) { m_m.reserve(n); }

private:
    static constexpr size_t index_from = 12;
    size_t slot_of(size_t member) const;
    void index_add(size_t member);
    void index_drop_slot(size_t slot);
    void rebuild();

    std::vector<member> m_m;
    // Open addressing over the members' positions plus one, kept once the object has index_from members.
    std::vector<uint32_t> m_ix;
};

// ─── reading ───────────────────────────────────────────────────────────────

// The document of `in`, read as serde_json reads one (no more than 128 levels deep); false with `err` set to
// serde_json's message, "<what> at line <l> column <c>".  With `fpha` the numbers of every array are held to that
// precision, refused when they do not fit it, and an array of numbers only is marked as kept in it.
bool parse(std::string_view in, jnode& out, std::string& err, jfloat fpha = jfloat::none);

// Whether `s` is well-formed UTF-8 as Rust's str takes it.
bool valid_utf8(std::string_view s);

// ─── writing ───────────────────────────────────────────────────────────────

struct write_style
{
    std::string_view indent;
    std::string_view newline;
    std::string_view space;
    bool plain() const { return indent.empty() && newline.empty() && space.empty(); }
};

void write(std::string& out, const jnode& v);
void write(std::string& out, const jnode& v, const write_style& st);
// A value written as the member or item of a pretty layout at nesting `level` (its own lines indented past it).
void write_at(std::string& out, const jnode& v, const write_style& st, int level);
// A string as serde_json quotes one.
void quote(std::string& out, std::string_view s);
// A double as serde_json writes one (ryu's layout): "1.0", "1e16", "0.0001", "1e-7", "-1.2345e19".
void write_f64(std::string& out, double v);

// ─── values ────────────────────────────────────────────────────────────────

// Equal as RedisJSON compares values: an integer never equals a float, an object's members in any order.
bool equal(const jnode& a, const jnode& b);
// What the value holds on the heap, as the store counts it.
size_t heap_bytes(const jnode& v);
// Precision `fp` applied to `v`: false when it does not fit (an infinity).
bool narrow(double v, jfloat fp, double& out);
// The name of a precision as FPHA errors give it ("BF16", "F16", "F32", "F64").
std::string_view jfloat_name(jfloat fp);
// An array kept in a precision becomes a plain one (its values stay as they are): what any edit of it does.
inline void unpin(jnode& v)
{
    if (v.is_array()) v.a().fp = jfloat::none;
}

// ─── a compact binary form, for persistence ────────────────────────────────

void encode(std::string& out, const jnode& v);
// The value encode() wrote at `p`; false when the bytes are not one.
bool decode(std::string_view& in, jnode& out, int depth = 0);

}   // namespace socketley::json
