#pragma once
// AMQP 1.0 on the wire (P5, OASIS AMQP 1.0): frames, the type system (every primitive, lists, maps, arrays, described
// values) as a tree, and the codes of the performatives, SASL frames, message sections and delivery states. No state
// and no socket, so a fuzzer drives it.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::amqp10
{

constexpr std::string_view header_amqp{"AMQP\0\1\0\0", 8};
constexpr std::string_view header_sasl{"AMQP\3\1\0\0", 8};
constexpr uint8_t frame_amqp = 0, frame_sasl = 1;

// Descriptor codes (domain 0x00000000).
namespace code
{
constexpr uint64_t open = 0x10, begin = 0x11, attach = 0x12, flow = 0x13, transfer = 0x14, disposition = 0x15,
                   detach = 0x16, end = 0x17, close = 0x18, error = 0x1d;
constexpr uint64_t received = 0x23, accepted = 0x24, rejected = 0x25, released = 0x26, modified = 0x27;
constexpr uint64_t source = 0x28, target = 0x29, delete_on_close = 0x2b;
constexpr uint64_t sasl_mechanisms = 0x40, sasl_init = 0x41, sasl_challenge = 0x42, sasl_response = 0x43,
                   sasl_outcome = 0x44;
constexpr uint64_t header = 0x70, delivery_annotations = 0x71, message_annotations = 0x72, properties = 0x73,
                   application_properties = 0x74, data = 0x75, amqp_sequence = 0x76, amqp_value = 0x77, footer = 0x78;
}   // namespace code

struct value
{
    enum class kind : uint8_t
    {
        null, boolean, ubyte, ushort, uint, ulong, byte, short_, int_, long_, float_, double_, char_, timestamp,
        uuid, binary, string, symbol, list, map, array, described, decimal
    };
    kind k{kind::null};
    uint64_t u{0};   // unsigned kinds, char, and a described value's ulong descriptor
    int64_t i{0};    // signed kinds and timestamp
    double d{0};
    std::string s;   // binary, string, symbol, uuid (16 bytes), decimal's bytes
    // list and array items; a map's keys and values in turn; a described value's descriptor then its value.
    std::vector<value> items;

    static value null_v() { return {}; }
    static value boolean(bool b) { value v; v.k = kind::boolean; v.u = b; return v; }
    static value ubyte(uint8_t x) { value v; v.k = kind::ubyte; v.u = x; return v; }
    static value ushort(uint16_t x) { value v; v.k = kind::ushort; v.u = x; return v; }
    static value uint_v(uint32_t x) { value v; v.k = kind::uint; v.u = x; return v; }
    static value ulong_v(uint64_t x) { value v; v.k = kind::ulong; v.u = x; return v; }
    static value long_v(int64_t x) { value v; v.k = kind::long_; v.i = x; return v; }
    static value int_v(int32_t x) { value v; v.k = kind::int_; v.i = x; return v; }
    static value timestamp(int64_t ms) { value v; v.k = kind::timestamp; v.i = ms; return v; }
    static value str(std::string_view x) { value v; v.k = kind::string; v.s = std::string(x); return v; }
    static value sym(std::string_view x) { value v; v.k = kind::symbol; v.s = std::string(x); return v; }
    static value bin(std::string_view x) { value v; v.k = kind::binary; v.s = std::string(x); return v; }
    static value list(std::vector<value> items) { value v; v.k = kind::list; v.items = std::move(items); return v; }
    static value map(std::vector<value> kv) { value v; v.k = kind::map; v.items = std::move(kv); return v; }
    // A described list: the performatives, sections and states.
    static value described(uint64_t code, value inner);

    bool is_null() const { return k == kind::null; }
    // The descriptor's code of a described value (a symbolic one not read), 0 otherwise.
    uint64_t descriptor() const;
    // A described value's value, or itself.
    const value& inner() const { return k == kind::described && items.size() == 2 ? items[1] : *this; }
    // A list's field `n` (fields past its end are null), as the composite types are read.
    const value& field(size_t n) const;
    bool numeric() const;
    uint64_t as_u() const;
    int64_t as_i() const;
    bool truthy() const { return k == kind::boolean ? u != 0 : false; }
    // A map's value of a symbol or string key.
    const value* get(std::string_view key) const;
};

// One value off the front of `in`; false when it does not read (nested past a bound or cut short).
bool decode(std::string_view in, size_t& at, value& out);
void encode(std::string& out, const value& v);
inline std::string encode(const value& v)
{
    std::string o;
    encode(o, v);
    return o;
}

struct frame
{
    uint8_t type{0};
    uint16_t channel{0};
    std::string_view body;   // after the extended header; empty for an empty (heartbeat) frame
};
// One frame from the front of `in`: 1 with `used`, 0 when not all there, -1 when it is no frame or above `max`.
int read_frame(std::string_view in, uint32_t max, frame& f, size_t& used);
void put_frame(std::string& out, uint8_t type, uint16_t channel, std::string_view body);

}   // namespace socketley::amqp10
