#pragma once
// AMQP 0-9-1 on the wire (P4): frames, the method arguments' types, field tables as RabbitMQ writes them, and a
// message's content header (its fourteen properties); no state and no socket, so a fuzzer drives all of it.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::amqp
{

constexpr std::string_view protocol_header{"AMQP\0\0\x09\x01", 8};
constexpr uint8_t frame_method = 1, frame_header = 2, frame_body = 3, frame_heartbeat = 8, frame_end = 0xCE;
constexpr uint32_t frame_min = 4096;

// The classes and the methods this broker speaks, as class << 16 | method.
constexpr uint32_t mid(uint16_t cls, uint16_t m) { return static_cast<uint32_t>(cls) << 16 | m; }
namespace m
{
constexpr uint32_t connection_start = mid(10, 10), connection_start_ok = mid(10, 11), connection_secure = mid(10, 20),
                   connection_secure_ok = mid(10, 21), connection_tune = mid(10, 30), connection_tune_ok = mid(10, 31),
                   connection_open = mid(10, 40), connection_open_ok = mid(10, 41), connection_close = mid(10, 50),
                   connection_close_ok = mid(10, 51), connection_blocked = mid(10, 60),
                   connection_unblocked = mid(10, 61), connection_update_secret = mid(10, 70),
                   connection_update_secret_ok = mid(10, 71);
constexpr uint32_t channel_open = mid(20, 10), channel_open_ok = mid(20, 11), channel_flow = mid(20, 20),
                   channel_flow_ok = mid(20, 21), channel_close = mid(20, 40), channel_close_ok = mid(20, 41);
constexpr uint32_t exchange_declare = mid(40, 10), exchange_declare_ok = mid(40, 11), exchange_delete = mid(40, 20),
                   exchange_delete_ok = mid(40, 21), exchange_bind = mid(40, 30), exchange_bind_ok = mid(40, 31),
                   exchange_unbind = mid(40, 40), exchange_unbind_ok = mid(40, 51);
constexpr uint32_t queue_declare = mid(50, 10), queue_declare_ok = mid(50, 11), queue_bind = mid(50, 20),
                   queue_bind_ok = mid(50, 21), queue_purge = mid(50, 30), queue_purge_ok = mid(50, 31),
                   queue_delete = mid(50, 40), queue_delete_ok = mid(50, 41), queue_unbind = mid(50, 50),
                   queue_unbind_ok = mid(50, 51);
constexpr uint32_t basic_qos = mid(60, 10), basic_qos_ok = mid(60, 11), basic_consume = mid(60, 20),
                   basic_consume_ok = mid(60, 21), basic_cancel = mid(60, 30), basic_cancel_ok = mid(60, 31),
                   basic_publish = mid(60, 40), basic_return = mid(60, 50), basic_deliver = mid(60, 60),
                   basic_get = mid(60, 70), basic_get_ok = mid(60, 71), basic_get_empty = mid(60, 72),
                   basic_ack = mid(60, 80), basic_reject = mid(60, 90), basic_recover_async = mid(60, 100),
                   basic_recover = mid(60, 110), basic_recover_ok = mid(60, 111), basic_nack = mid(60, 120);
constexpr uint32_t confirm_select = mid(85, 10), confirm_select_ok = mid(85, 11);
constexpr uint32_t tx_select = mid(90, 10), tx_select_ok = mid(90, 11), tx_commit = mid(90, 20),
                   tx_commit_ok = mid(90, 21), tx_rollback = mid(90, 30), tx_rollback_ok = mid(90, 31);
}   // namespace m

// The reply codes of the specification.
namespace code
{
constexpr uint16_t ok = 200, content_too_large = 311, no_route = 312, no_consumers = 313, connection_forced = 320,
                   invalid_path = 402, access_refused = 403, not_found = 404, resource_locked = 405,
                   precondition_failed = 406, frame_error = 501, syntax_error = 502, command_invalid = 503,
                   channel_error = 504, unexpected_frame = 505, resource_error = 506, not_allowed = 530,
                   not_implemented = 540, internal_error = 541;
}

struct frame
{
    uint8_t type{0};
    uint16_t channel{0};
    std::string_view payload;
};

// One frame from the front of `in`: 1 with `used` its length, 0 when its bytes are not all there, -1 when it is no
// frame (larger than `frame_max`, or not closed by frame-end).
int read_frame(std::string_view in, uint32_t frame_max, frame& f, size_t& used);
// A frame of `type` on `channel` around `payload`, appended to `out`.
void put_frame(std::string& out, uint8_t type, uint16_t channel, std::string_view payload);

// A field's value: the type letter RabbitMQ writes, and what it holds.
struct field;
struct value
{
    char type{'V'};
    int64_t i{0};          // t b B s u I i l T, and D's digits
    uint8_t scale{0};      // D
    double d{0};           // f d
    std::string s;         // S x
    std::vector<field> fields;   // F
    std::vector<value> array;   // A
    // Defined below `field`: a value made here needs `field` whole (clang instantiates vector<field>'s destructor
    // at the first value constructed, GCC only where it is used).
    static value str(std::string_view v);
    static value i64(int64_t v);
    static value boolean(bool v);
    static value stamp(int64_t secs);
    static value of(std::vector<field> t);
    // Whether it is a number of any width, and as one.
    bool numeric() const;
};
struct field
{
    std::string name;
    value v;
};
using table = std::vector<field>;

inline value value::str(std::string_view v) { value x; x.type = 'S'; x.s = std::string(v); return x; }
inline value value::i64(int64_t v) { value x; x.type = 'l'; x.i = v; return x; }
inline value value::boolean(bool v) { value x; x.type = 't'; x.i = v ? 1 : 0; return x; }
inline value value::stamp(int64_t secs) { value x; x.type = 'T'; x.i = secs; return x; }

inline value value::of(table t)
{
    value x;
    x.type = 'F';
    x.fields = std::move(t);
    return x;
}

const value* find(const table& t, std::string_view name);
// A string or a number of `t`'s `name`, as text; empty when it has none.
std::string text_of(const table& t, std::string_view name);
// An integer of `t`'s `name` (any width, or a string of digits as some clients send them), or `fallback`.
int64_t int_of(const table& t, std::string_view name, int64_t fallback);
// Two values equal as RabbitMQ compares a binding's arguments: same type and contents.
bool same(const value& a, const value& b);

class reader
{
public:
    explicit reader(std::string_view in) : m_in(in) {}
    uint8_t octet();
    uint16_t u16();
    uint32_t u32();
    uint64_t u64();
    std::string_view shortstr();
    std::string_view longstr();
    // A table's bytes (its 4-byte length taken off) and decoded.
    std::string_view table_bytes();
    bool read_table(table& out);
    // The bits of one octet, in the order the arguments name them.
    bool bit(int index, uint8_t bits) const { return (bits >> index) & 1; }
    bool ok() const { return m_ok; }
    size_t left() const { return m_ok ? m_in.size() - m_at : 0; }
    std::string_view rest() const { return m_ok ? m_in.substr(m_at) : std::string_view(); }

private:
    bool need(size_t n);
    bool read_value(value& v, int depth);
    bool read_table_at(std::string_view bytes, table& out, int depth);
    std::string_view m_in;
    size_t m_at{0};
    bool m_ok{true};
};

class writer
{
public:
    writer& octet(uint8_t v);
    writer& u16(uint16_t v);
    writer& u32(uint32_t v);
    writer& u64(uint64_t v);
    writer& shortstr(std::string_view s);   // cut at 255 bytes
    writer& longstr(std::string_view s);
    writer& put_table(const table& t);
    writer& raw_table(std::string_view bytes);   // a table already encoded, its length put before it
    writer& bits(std::initializer_list<bool> b);
    std::string& out() { return m_out; }
    std::string take() { return std::move(m_out); }

private:
    void put_value(const value& v);
    std::string m_out;
};

// A method's payload: its class and method id, then the arguments `w` holds.
std::string method_payload(uint32_t id, std::string_view args);
// The id of a method frame's payload, its arguments after; false when it is shorter than an id.
bool method_of(std::string_view payload, uint32_t& id, std::string_view& args);

// A content header's fourteen properties, each there when its flag is.
struct properties
{
    uint16_t flags{0};
    std::string content_type, content_encoding;
    table headers;
    uint8_t delivery_mode{0}, priority{0};
    std::string correlation_id, reply_to, expiration, message_id;
    uint64_t timestamp{0};
    std::string type, user_id, app_id, cluster_id;
    static constexpr uint16_t f_content_type = 0x8000, f_content_encoding = 0x4000, f_headers = 0x2000,
                              f_delivery_mode = 0x1000, f_priority = 0x0800, f_correlation_id = 0x0400,
                              f_reply_to = 0x0200, f_expiration = 0x0100, f_message_id = 0x0080,
                              f_timestamp = 0x0040, f_type = 0x0020, f_user_id = 0x0010, f_app_id = 0x0008,
                              f_cluster_id = 0x0004;
    bool has(uint16_t f) const { return (flags & f) != 0; }
};
// The property list as a content header carries it (flags, then the fields), and back; false when it does not read
// (a continuation flag, which no client sends, is refused too).
bool decode_properties(std::string_view bytes, properties& p);
std::string encode_properties(const properties& p);

// A content header frame's payload: class 60, weight 0, the body's size, then the properties' bytes.
struct content_header
{
    uint16_t cls{60};
    uint64_t body_size{0};
    std::string_view props;
};
bool read_content_header(std::string_view payload, content_header& h);
std::string content_header_payload(uint64_t body_size, std::string_view props);

// RabbitMQ's topic-exchange match: words split at '.', '*' one word, '#' none or more.
bool topic_matches(std::string_view pattern, std::string_view key);

}   // namespace socketley::amqp
