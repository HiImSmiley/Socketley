// test_kafka_codec: every Kafka message the stream's generated codecs know (every request, response and header of the
// specifications under socketley/runtime/stream/kafka/spec/), at every version it names, filled with a value of its
// own in every field (kafka_codec_cases.inc, written by scripts/kafka_codec_cases.py) and taken round: encoded,
// decoded, encoded again. The two encodings must be equal and the decode must take every byte; that fails for a field
// one side reads at a version the other does not write, a flexible version taken for a fixed one, a compact length
// counted as a fixed one, a tagged field written but not read back, a nullable flag lost.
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
            INFO(c.name << " v" << v << ": " << why);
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
