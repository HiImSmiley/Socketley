// test_kafka_codec: every Kafka message the stream's generated codecs know (every request, response and header of the
// specifications under socketley/runtime/stream/kafka/spec/), at every version it names, filled with a value of its
// own in every field (kafka_codec_cases.inc, written by scripts/kafka_codec_cases.py) and taken round: encoded,
// decoded, encoded again. The two encodings must be equal and the decode must take every byte; that fails for a field
// one side reads at a version the other does not write, a flexible version taken for a fixed one, a compact length
// counted as a fixed one, a tagged field written but not read back, a nullable flag lost. Decoded again into a message
// that holds another version's decode, as the stream reuses its produce request, it must be its fresh decode.
//
// Deterministic: the same values every run (fuzz_kafka_request covers the codec with random bytes). Its cases are
// checked to be what the generator writes (scripts/kafka_codec_cases.py --check), so a new spec adds its case.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdint>
#include <string>
#include <string_view>

#include "runtime/stream/kafka/kafka_messages.h"

using namespace socketley::kafka;

namespace
{

// Strings and bytes from a pool that outlives every message (their fields are views).
std::string_view pool(int& n)
{
    // Never empty: an empty string is a tagged field's default and is left out, which a round trip takes too, but a
    // value says more. One long enough for a two-byte compact length.
    static const std::string strings[] = {"alpha", "b", "gamma-delta", "e.f.g", "h_i", "j-k-l-m", "nop", "qrstuvwxyz",
                                          std::string(300, 'x'), "z"};
    constexpr int count = sizeof strings / sizeof strings[0];
    return strings[n++ % count];
}

uuid fill_uuid(int& n)
{
    uuid u{};
    for (size_t i = 0; i < u.size(); ++i)
        u[i] = static_cast<uint8_t>(n * 31 + static_cast<int>(i));
    ++n;
    return u;
}

records_ref records_of(int& n)
{
    static const std::string blob(61, 'R');
    records_ref r;
    r.mem = std::string_view(blob).substr(0, 20 + (n++ % 40));
    return r;
}

template <typename T>
std::string round_trip(const T& x, int16_t v)
{
    writer w;
    x.encode(w, v);
    const std::string a = w.out();
    reader r(a);
    T y;
    if (!y.decode(r, v) || !r.ok())
        return "the decode refused its own encoding (" + std::to_string(a.size()) + " bytes)";
    if (r.left() != 0)
        return "the decode left " + std::to_string(r.left()) + " of " + std::to_string(a.size()) + " bytes";
    writer w2;
    y.encode(w2, v);
    if (w2.out() != a)
        return "encoded again it is " + std::to_string(w2.out().size()) + " bytes, not " + std::to_string(a.size());
    // Decoded into a message that holds another version's decode, as a reused request is, it is the fresh decode in
    // every field: what that version left out or the tags did not carry is the default again, an array as long as
    // this one's. Compared by its encoding at every version, so a field one version lacks is seen in another.
    const auto same_at_all = [&y](const T& z) -> std::string
    {
        for (int16_t w = T::min_version; w <= T::max_version; ++w)
        {
            writer wy, wz;
            y.encode(wy, w);
            z.encode(wz, w);
            if (wy.out() != wz.out())
                return "it encodes at v" + std::to_string(w) + " otherwise than its fresh decode";
        }
        return {};
    };
    for (int16_t u = T::min_version; u <= T::max_version; ++u)
    {
        writer wu;
        x.encode(wu, u);
        const std::string b = wu.out();
        T z;
        reader ru(b);
        if (!z.decode(ru, u))
            continue;
        reader rv(a);
        if (!z.decode(rv, v))
            return "decoded over its v" + std::to_string(u) + " decode it refused its own encoding";
        if (std::string why = same_at_all(z); !why.empty())
            return "decoded over its v" + std::to_string(u) + " decode " + why;
    }
    // An empty message decoded over a filled one leaves it empty.
    {
        writer we;
        T{}.encode(we, v);
        const std::string e = we.out();
        T fresh, z = y;
        reader rf(e), rz(e);
        if (!fresh.decode(rf, v) || !z.decode(rz, v))
            return "the decode refused an empty message";
        writer wf, wz;
        fresh.encode(wf, v);
        z.encode(wz, v);
        if (wf.out() != wz.out())
            return "an empty message decoded over a filled one is not empty";
    }
    return {};
}

struct codec_case
{
    const char* name;
    int16_t min, max;
    std::string (*run)(int16_t v);
};

#include "kafka_codec_cases.inc"

}   // namespace

TEST_CASE("every message at every version encodes, decodes and encodes again to the same bytes")
{
    int messages = 0, versions = 0;
    for (const codec_case& c : codec_cases)
    {
        ++messages;
        for (int16_t v = c.min; v <= c.max; ++v)
        {
            ++versions;
            const std::string why = c.run(v);
            INFO(std::string(c.name) << " v" << v << ": " << why);
            CHECK(why.empty());
        }
    }
    // The specifications as checked in: every request and response the stream speaks, and the headers.
    CHECK(messages >= 140);
    CHECK(versions >= 548);
    MESSAGE(messages << " messages, " << versions << " versions");
}

TEST_CASE("a filled message is not the empty one: the values reach the wire")
{
    // A round trip of default-constructed messages would pass by writing nothing; the filled ones write their values.
    ProduceRequest p;
    int n = 1;
    fill(p, n);
    writer w;
    p.encode(w, 9);
    CHECK(w.out().size() > 40);
    ProduceRequest q;
    reader r(w.out());
    REQUIRE(q.decode(r, 9));
    REQUIRE(q.topic_data.size() == 2);
    CHECK(q.topic_data[0].name == p.topic_data[0].name);
    CHECK(q.topic_data[1].partition_data.size() == 2);
    CHECK(q.acks == p.acks);
    CHECK(q.timeout_ms == p.timeout_ms);
}
