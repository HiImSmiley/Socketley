// Fuzz target: AMQP 0-9-1 on the wire as a stream's --amqp reads it (socketley/runtime/stream/amqp/amqp_wire.h):
// frames, method arguments, field tables and a content header's properties, and the topic exchange's match.
//
// The first input byte picks what the rest is read as: AMQP 0-9-1's frames, a table, properties, a topic match, or
// AMQP 1.0's frames and values (P5).
//
// Properties checked, beyond "did it crash":
//   * a frame read from the front of the bytes lies inside them and is closed by frame-end;
//   * a table or a property list that decodes encodes again to bytes that decode to the same encoding;
//   * a reader never hands out more bytes than it was given.
//
// WHAT THIS TARGET DOES NOT COVER: what the broker does with a method (stream_amqp.cpp), which needs a ring.

#include "fuzz_common.h"
#include "runtime/stream/amqp/amqp_wire.h"
#include "runtime/stream/amqp/amqp10_codec.h"

#include <string>

namespace
{

namespace a = socketley::amqp;

void frames(std::string_view in)
{
    while (!in.empty())
    {
        a::frame f;
        size_t used = 0;
        const int got = a::read_frame(in, 131072, f, used);
        if (got <= 0)
            return;
        FUZZ_CHECK(used >= 8 && used <= in.size(), "a frame longer than its bytes");
        FUZZ_CHECK(f.payload.data() >= in.data() && f.payload.data() + f.payload.size() <= in.data() + in.size(),
                   "a payload outside the frame");
        FUZZ_CHECK(static_cast<uint8_t>(in[used - 1]) == a::frame_end, "a frame not closed by frame-end");
        if (f.type == a::frame_method)
        {
            uint32_t id = 0;
            std::string_view args;
            if (a::method_of(f.payload, id, args))
            {
                a::reader r(args);
                r.u16();
                r.shortstr();
                r.shortstr();
                r.octet();
                a::table t;
                r.read_table(t);
                FUZZ_CHECK(r.left() <= args.size(), "a reader past its bytes");
            }
        }
        if (f.type == a::frame_header)
        {
            a::content_header h;
            if (a::read_content_header(f.payload, h))
            {
                a::properties p;
                if (a::decode_properties(h.props, p))
                {
                    const std::string once = a::encode_properties(p);
                    a::properties q;
                    FUZZ_CHECK(a::decode_properties(once, q), "encoded properties that do not decode");
                    FUZZ_CHECK(a::encode_properties(q) == once, "properties that change when encoded again");
                }
            }
        }
        in.remove_prefix(used);
    }
}

void table_round_trip(std::string_view in)
{
    a::writer w;
    w.raw_table(in);
    a::reader r(w.out());
    a::table t;
    if (!r.read_table(t))
        return;
    a::writer w1;
    w1.put_table(t);
    a::reader r2(w1.out());
    a::table t2;
    FUZZ_CHECK(r2.read_table(t2), "an encoded table that does not decode");
    a::writer w2;
    w2.put_table(t2);
    FUZZ_CHECK(w1.out() == w2.out(), "a table that changes when encoded again");
}

void properties_round_trip(std::string_view in)
{
    a::properties p;
    if (!a::decode_properties(in, p))
        return;
    const std::string once = a::encode_properties(p);
    a::properties q;
    FUZZ_CHECK(a::decode_properties(once, q), "encoded properties that do not decode");
    FUZZ_CHECK(a::encode_properties(q) == once, "properties that change when encoded again");
}

void topics(std::string_view in)
{
    const size_t nl = in.find('\n');
    if (nl == std::string_view::npos || in.size() > 512)
        return;
    const std::string_view pattern = in.substr(0, nl), key = in.substr(nl + 1);
    const bool m = a::topic_matches(pattern, key);
    // A pattern of the key itself always matches; '#' matches anything.
    FUZZ_CHECK(a::topic_matches(key, key) || key.find_first_of("*#") != std::string_view::npos, "a key not matching itself");
    FUZZ_CHECK(a::topic_matches("#", key), "'#' not matching a key");
    (void)m;
}

// AMQP 1.0: frames off the front, each body's values decoded, and what decodes encoded and decoded again the same.
void amqp10(std::string_view in)
{
    namespace v = socketley::amqp10;
    while (!in.empty())
    {
        v::frame f;
        size_t used = 0;
        if (v::read_frame(in, 1u << 20, f, used) <= 0)
            break;
        FUZZ_CHECK(used >= 8 && used <= in.size(), "a 1.0 frame longer than its bytes");
        size_t at = 0;
        v::value val;
        if (v::decode(f.body, at, val))
        {
            FUZZ_CHECK(at <= f.body.size(), "a 1.0 decode past its bytes");
            if (val.k != v::value::kind::array)
            {
                const std::string once = v::encode(val);
                size_t at2 = 0;
                v::value again;
                FUZZ_CHECK(v::decode(once, at2, again) && at2 == once.size(), "an encoded 1.0 value that does not decode");
                FUZZ_CHECK(v::encode(again) == once, "a 1.0 value that changes when encoded again");
            }
        }
        in.remove_prefix(used);
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view body(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] & 7)
    {
        case 0: frames(body); break;
        case 1: table_round_trip(body); break;
        case 2: properties_round_trip(body); break;
        case 3: topics(body); break;
        default: amqp10(body); break;
    }
    return 0;
}
