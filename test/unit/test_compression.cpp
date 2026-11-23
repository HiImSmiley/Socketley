#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "shared/http/body_coding.h"
#include "shared/persist/segment_log_codec.h"
#include "shared/util/base64.h"
#include "shared/util/brotli.h"
#include "shared/util/crc.h"
#include "shared/util/deflate.h"
#include "shared/util/gzip.h"
#include "shared/util/lz4.h"
#include "shared/util/snappy.h"
#include "shared/util/xxhash.h"
#include "shared/util/zstd.h"

namespace
{

struct vector_case
{
    const char* input;
    const char* kind;
    size_t length;
    const char* codec;
    const char* variant;
    const char* compressed_b64;
};

const vector_case cases[] = {
#include "compression_cases.inc"
};

struct hash_case
{
    const char* input;
    uint32_t xxh32;
    uint64_t xxh64;
};

const hash_case hashes[] = {
#include "compression_hashes.inc"
};

struct brotli_case
{
    const char* input;
    const char* kind;
    size_t length;
    int quality;
    int window_bits;
    int mode;
    const char* compressed_b64;
};

const brotli_case brotli_cases[] = {
#include "brotli_cases.inc"
};

// The generator gen_compression_cases.py mirrors: JSON lines of orders by a 64-bit LCG, or the LCG's bytes; and
// gen_brotli_cases.py's prose, English words some capitalized.
std::string make_input(std::string_view kind, size_t n)
{
    static const char* const status[] = {"paid", "shipped", "returned", "open"};
    static const char* const words[] = {"the", "of", "and", "time", "people", "year", "world", "house", "information",
                                        "government", "between", "important", "children", "following", "something",
                                        "because", "without", "through"};
    static const char* const after[] = {" ", ", ", ". ", "ing ", "\n"};
    uint64_t x = 0x2545F4914F6CDD1Dull;
    std::string out;
    size_t i = 0;
    while (out.size() < n)
    {
        x = x * 6364136223846793005ull + 1442695040888963407ull;
        if (kind == "text")
        {
            char b[96];
            const int k = std::snprintf(b, sizeof b, "{\"order\":%zu,\"status\":\"%s\",\"customer\":%llu}\n", i,
                                        status[(x >> 33) % 4], static_cast<unsigned long long>((x >> 40) % 1000));
            out.append(b, static_cast<size_t>(k));
            ++i;
        }
        else if (kind == "prose")
        {
            std::string w = words[(x >> 33) % 18];
            if ((x >> 50) % 5 == 0)
                w[0] = static_cast<char>(w[0] - 'a' + 'A');
            else if ((x >> 50) % 11 == 1)
                for (char& c : w)
                    c = static_cast<char>(c - 'a' + 'A');
            out += w;
            out += after[(x >> 40) % 5];
        }
        else
            out.push_back(static_cast<char>(x >> 56));
    }
    out.resize(n);
    return out;
}

bool open_as(std::string_view codec, std::string_view in, std::string& out, size_t limit)
{
    out.clear();
    if (codec == "gzip")
        return socketley::gzip::decompress(in, out, limit);
    if (codec == "snappy")
        return socketley::snappy::decompress_java(in, out, limit);
    if (codec == "lz4")
        return socketley::lz4::decompress_frames(in, out, limit);
    return socketley::zstd::decompress(in, out, limit);
}

std::string bytes_of(const vector_case& c)
{
    std::string raw;
    REQUIRE(socketley::base64::decode(c.compressed_b64, raw));
    return raw;
}

}   // namespace

TEST_CASE("every vector a real encoder wrote opens to its input, in gzip, snappy, lz4 and zstd")
{
    int seen[4]{};
    for (const auto& c : cases)
    {
        const std::string label = std::string(c.input) + " " + c.codec + " " + c.variant;
        CAPTURE(label);
        const std::string want = make_input(c.kind, c.length);
        std::string got;
        CHECK(open_as(c.codec, bytes_of(c), got, 1u << 20));
        CHECK(got == want);
        ++seen[std::string_view(c.codec) == "gzip" ? 0 : std::string_view(c.codec) == "snappy" ? 1
               : std::string_view(c.codec) == "lz4" ? 2 : 3];
    }
    for (const int n : seen)
        CHECK(n >= 5);
}

TEST_CASE("XXH32 and XXH64 are the reference's, and XXH64 in pieces is XXH64 whole")
{
    for (const auto& h : hashes)
    {
        CAPTURE(h.input);
        const vector_case* c = nullptr;
        for (const auto& v : cases)
            if (std::string_view(v.input) == h.input)
                c = &v;
        REQUIRE(c != nullptr);
        const std::string in = make_input(c->kind, c->length);
        CHECK(socketley::xxhash::xxh32(in.data(), in.size()) == h.xxh32);
        CHECK(socketley::xxhash::xxh64(in.data(), in.size()) == h.xxh64);
        socketley::xxhash::xxh64_state s;
        for (size_t at = 0; at < in.size(); at += 7)
            s.update(in.data() + at, std::min<size_t>(7, in.size() - at));
        CHECK(s.digest() == h.xxh64);
    }
}

TEST_CASE("CRC-32 folded is CRC-32 by table at every length and alignment, and the CRCs combine")
{
    const std::string data = make_input("noise", 4096);
    for (size_t off = 0; off < 16; ++off)
        for (size_t n : {0, 1, 15, 16, 127, 128, 129, 255, 256, 1000, 4000})
        {
            if (off + n > data.size())
                continue;
            CAPTURE(off);
            CAPTURE(n);
            CHECK(socketley::crc::crc32(data.data() + off, n) ==
                  ~socketley::crc::crc32_register(~0u, data.data() + off, n));
        }
    CHECK(socketley::crc::crc32("123456789", 9) == 0xCBF43926u);
    CHECK(socketley::crc::crc32c("123456789", 9) == 0xE3069283u);
    CHECK(socketley::crc::crc64nvme("123456789", 9) == 0xAE8B14860A799888ull);
    for (size_t cut : {0, 1, 100, 2048, 4095, 4096})
    {
        const std::string_view a(data.data(), cut), b(data.data() + cut, data.size() - cut);
        CHECK(socketley::crc::crc32_combine(socketley::crc::crc32(a), socketley::crc::crc32(b), b.size()) ==
              socketley::crc::crc32(data));
        CHECK(socketley::crc::crc32c_combine(socketley::crc::crc32c(a), socketley::crc::crc32c(b), b.size()) ==
              socketley::crc::crc32c(data));
        CHECK(socketley::crc::crc64nvme_combine(socketley::crc::crc64nvme(a.data(), a.size()),
                                                socketley::crc::crc64nvme(b.data(), b.size()), b.size()) ==
              socketley::crc::crc64nvme(data.data(), data.size()));
    }
}

TEST_CASE("a cut or a flipped byte never crashes a decoder, and a checksum catches the flip")
{
    for (const auto& c : cases)
    {
        const std::string in = bytes_of(c);
        if (in.size() > 4096)
            continue;
        const std::string label = std::string(c.input) + " " + c.codec + " " + c.variant;
        CAPTURE(label);
        const std::string want = make_input(c.kind, c.length);
        std::string got;
        // Cut short, the bytes are another stream: none opens to the input (an empty input has short streams too).
        for (size_t cut = 0; cut < in.size() && !want.empty(); ++cut)
            if (open_as(c.codec, std::string_view(in).substr(0, cut), got, 1u << 20))
                CHECK(got != want);
        // gzip's CRC-32, the lz4 frame's content checksum and zstd's with one say a changed byte is not the input.
        const bool summed = std::string_view(c.codec) == "gzip" ||
                            (std::string_view(c.codec) == "lz4" && std::string_view(c.variant) == "linked") ||
                            (std::string_view(c.codec) == "zstd" && std::string_view(c.variant) == "level 3");
        for (size_t at = 0; at < in.size(); ++at)
        {
            std::string flipped = in;
            flipped[at] = static_cast<char>(flipped[at] ^ 0x41);
            const bool opened = open_as(c.codec, flipped, got, 1u << 20);
            if (summed && opened)
                CHECK(got == want);
        }
    }
}

TEST_CASE("what would open past its limit is refused before it is held")
{
    const std::string zeros(4u << 20, '\0');
    std::string snappy_bytes;
    socketley::snappy::compress(zeros, snappy_bytes);
    const std::string gz = socketley::gzip_of(zeros);
    std::string out;
    CHECK_FALSE(socketley::snappy::decompress_java(snappy_bytes, out, 1u << 20));
    CHECK(out.size() <= (1u << 20));
    out.clear();
    CHECK_FALSE(socketley::gzip::decompress(gz, out, 1u << 20));
    CHECK(out.size() <= (1u << 20) + 1);
    out.clear();
    CHECK(socketley::gzip::decompress(gz, out, 4u << 20));
    CHECK(out == zeros);
    for (const auto& c : cases)
        if (c.length > 100000)
        {
            CAPTURE(c.codec);
            CHECK_FALSE(open_as(c.codec, bytes_of(c), out, c.length - 1));
            CHECK(open_as(c.codec, bytes_of(c), out, c.length));
        }
}

// lz4 and zstd batches come from the clients that write them, in test_stream_clients; their decoders from the vectors.
TEST_CASE("a batch's records open whatever its codec, and an unknown codec or a broken one is refused")
{
    namespace sl = socketley::seglog;
    sl::batch_builder bb(1700000000000);
    for (int i = 0; i < 50; ++i)
        bb.add(1700000000000 + i, "k" + std::to_string(i), false, make_input("text", 200 + i), false);
    const std::string plain = bb.finish();
    sl::batch_view v;
    const char* why = nullptr;
    REQUIRE(sl::batch_view::parse(plain.data(), plain.size(), v, why));
    const std::string_view records(plain.data() + sl::batch_header, plain.size() - sl::batch_header);

    std::vector<std::pair<sl::codec, std::string>> packed;
    packed.emplace_back(sl::codec::gzip, socketley::gzip_of(records));
    std::string sn;
    socketley::snappy::compress(records, sn);
    packed.emplace_back(sl::codec::snappy, sn);
    for (const auto& [cd, body] : packed)
    {
        CAPTURE(static_cast<int>(cd));
        std::string b = plain.substr(0, sl::batch_header) + body;
        sl::store_be32(b.data() + 8, static_cast<int32_t>(b.size() - sl::batch_prefix));
        b[22] = static_cast<char>((static_cast<uint8_t>(b[22]) & ~7) | static_cast<uint8_t>(cd));
        sl::reseal(b.data(), static_cast<uint32_t>(b.size()));
        sl::batch_view bv;
        REQUIRE(sl::batch_view::parse(b.data(), b.size(), bv, why));
        CHECK(bv.compression() == cd);
        std::string buf;
        std::vector<std::string> values;
        CHECK(sl::for_each_record_opened(b.data(), bv, buf, [&](const sl::record_view& r) { values.emplace_back(r.value); }, why));
        REQUIRE(values.size() == 50);
        CHECK(values[49] == make_input("text", 249));
        // A codec of 5 to 7 is none Kafka has.
        std::string odd = b;
        odd[22] = static_cast<char>((static_cast<uint8_t>(odd[22]) & ~7) | 6);
        sl::reseal(odd.data(), static_cast<uint32_t>(odd.size()));
        REQUIRE(sl::batch_view::parse(odd.data(), odd.size(), bv, why));
        std::string_view recs;
        CHECK_FALSE(sl::open_records(odd.data(), bv, buf, recs, why));
        // Compressed bytes cut short do not open.
        std::string cut = b.substr(0, b.size() - 3);
        sl::store_be32(cut.data() + 8, static_cast<int32_t>(cut.size() - sl::batch_prefix));
        sl::reseal(cut.data(), static_cast<uint32_t>(cut.size()));
        REQUIRE(sl::batch_view::parse(cut.data(), cut.size(), bv, why));
        CHECK_FALSE(sl::for_each_record_opened(cut.data(), bv, buf, [](const sl::record_view&) {}, why));
    }
}

TEST_CASE("every stream the reference brotli encoder wrote opens to its input, at each quality, window and mode")
{
    namespace br = socketley::brotli;
    for (const auto& c : brotli_cases)
    {
        CAPTURE(c.input);
        CAPTURE(c.quality);
        CAPTURE(c.window_bits);
        CAPTURE(c.mode);
        std::string packed, out = "kept";
        REQUIRE(socketley::base64::decode(c.compressed_b64, packed));
        CHECK(br::decompress(packed, out, c.length) == br::status::ok);
        CHECK(out == "kept" + make_input(c.kind, c.length));
        // One byte short of the limit is refused as too large, never held past it.
        if (c.length > 0)
        {
            out.clear();
            CHECK(br::decompress(packed, out, c.length - 1) == br::status::too_large);
            CHECK(out.size() <= c.length - 1);
        }
        // Cut short, or with a byte after its end, it is refused.
        if (packed.size() > 1)
        {
            out.clear();
            CHECK(br::decompress(std::string_view(packed).substr(0, packed.size() - 1), out, c.length) != br::status::ok);
        }
        out.clear();
        CHECK(br::decompress(packed + "x", out, c.length + 1) == br::status::bad);
    }
}

TEST_CASE("a damaged brotli stream is refused or opens to something else, and never reads or writes out of bounds")
{
    namespace br = socketley::brotli;
    for (const auto& c : brotli_cases)
    {
        if (std::string_view(c.input) != "prose" || c.quality != 11 || c.window_bits != 22)
            continue;
        std::string packed;
        REQUIRE(socketley::base64::decode(c.compressed_b64, packed));
        const std::string want = make_input(c.kind, c.length);
        for (size_t i = 0; i < packed.size(); i += 7)
            for (const uint8_t flip : {uint8_t{0x01}, uint8_t{0x80}, uint8_t{0x5a}})
            {
                std::string bad = packed;
                bad[i] = static_cast<char>(bad[i] ^ flip);
                std::string out;
                if (br::decompress(bad, out, 4 * c.length) == br::status::ok)
                    CHECK(out.size() <= 4 * c.length);
            }
    }
    // The large-window marker of RFC 7932's successor is not RFC 7932's, and an empty input is no stream.
    std::string out;
    CHECK(br::decompress(std::string_view("\x11\x01", 2), out, 100) == br::status::bad);
    CHECK(br::decompress("", out, 100) == br::status::bad);
}

// A request body a client compressed (Content-Encoding), as Python's zlib wrote each: gzip, the zlib stream "deflate"
// names, the raw DEFLATE some clients send under that name, and deflate then gzip over one body; br as the reference
// encoder wrote it.
TEST_CASE("a compressed request body opens by its Content-Encoding, and a wrong or unknown one is refused")
{
    namespace h = socketley::http;
    using st = h::body_coding_status;
    std::string plain;
    for (int i = 0; i < 3; ++i)
        plain += R"([{"id":1,"title":"Le Petit Prince"},{"id":2,"title":"Harry Potter and the Half-Blood Prince"}])";
    const auto b64 = [](const char* s) {
        std::string raw;
        REQUIRE(socketley::base64::decode(s, raw));
        return raw;
    };
    const std::string gz = b64("H4sIAAAAAAACA4uuVspMUbIy1FEqySzJSVWyUvJJVQhIBXIUAooy85JTlWp1IEqMEEo8EouKKhUC8ktKUosUEvNSFEoyUhU8EnPSdJ1y8vNT4Dpjo4ew6QDFG4OKGgEAAA==");
    const std::string zl = b64("eNqLrlbKTFGyMtRRKsksyUlVslLySVUISAVyFAKKMvOSU5VqdSBKjBBKPBKLiioVAvJLSlKLFBLzUhRKMlIVPBJz0nSdcvLzU+A6Y6OHsOkAm0Fcgw==");
    const std::string raw = b64("i65WykxRsjLUUSrJLMlJVbJS8klVCEgFchQCijLzklOVanUgSowQSjwSi4oqFQLyS0pSixQS81IUSjJSFTwSc9J0nXLy81PgOmOjh7DpAA==");
    const std::string both = b64("H4sIAAAAAAACAwFVAKr/eNqLrlbKTFGyMtRRKsksyUlVslLySVUISAVyFAKKMvOSU5VqdSBKjBBKPBKLiioVAvJLSlKLFBLzUhRKMlIVPBJz0nSdcvLzU+A6Y6OHsOkAm0Fcgzv+ATxVAAAA");
    const std::string br = b64("GxkBwJwJdkwLvNJ0eE7w/c5p1Zu/gW2VQTmllNJtCgmqmNJKp88p55p6W0KB5QFIB6eDhyyVs37JaJ8TJaAvQKm8/dbYDAAq1Va9tt4aFeOs7E2Ue7t3Aw==");
    const auto open = [](std::string_view codings, std::string body, size_t limit = 1u << 20) {
        std::string why;
        const st s = h::decode_body(codings, body, limit, why);
        return std::pair{s, s == st::ok ? body : why};
    };
    for (const auto& [codings, body] : {std::pair<std::string_view, std::string>{"gzip", gz}, {"x-gzip", gz},
                                        {"GZip", gz}, {"deflate", zl}, {"deflate", raw}, {"deflate, gzip", both},
                                        {"identity, gzip", gz}, {"identity", plain}, {"br", br}, {"BR", br}})
    {
        CAPTURE(codings);
        CHECK(open(codings, body) == std::pair{st::ok, plain});
    }
    // A coding none of these is refused as unsupported, a body that is not its coding as bad.
    CHECK(open("compress", zl).first == st::unsupported);
    CHECK(open("gzip, zstd", gz).first == st::unsupported);
    CHECK(open("br", gz).first == st::bad);
    CHECK(open("br", br, plain.size() - 1).first == st::too_large);
    CHECK(open("gzip", zl).first == st::bad);
    CHECK(open("gzip", gz.substr(0, gz.size() - 2)).first == st::bad);
    // The Adler-32 a zlib stream ends with is checked.
    std::string flipped = zl;
    flipped.back() = static_cast<char>(flipped.back() ^ 1);
    CHECK(open("deflate", flipped).first == st::bad);
    CHECK(open("deflate", raw + "x").first == st::bad);
    // Opening past the limit is refused, exactly the limit is not.
    CHECK(open("gzip", gz, plain.size() - 1).first == st::too_large);
    CHECK(open("deflate", zl, plain.size() - 1).first == st::too_large);
    CHECK(open("deflate", zl, plain.size()).first == st::ok);
    const std::string bomb = socketley::gzip_of(std::string(8u << 20, '\0'));
    CHECK(open("gzip", bomb).first == st::too_large);
}

TEST_CASE("an answer is encoded in the coding its client takes, and opens again to itself")
{
    namespace h = socketley::http;
    CHECK(h::answer_coding("") == "");
    CHECK(h::answer_coding("gzip") == "gzip");
    CHECK(h::answer_coding("br") == "br");
    CHECK(h::answer_coding("deflate") == "deflate");
    CHECK(h::answer_coding("gzip, deflate, br") == "gzip");
    CHECK(h::answer_coding("gzip;q=0, br") == "br");
    CHECK(h::answer_coding("identity") == "");
    CHECK(h::answer_coding("zstd") == "");
    for (const size_t n : {size_t{0}, size_t{1}, size_t{4000}, size_t{70000}, size_t{1} << 21})
        for (const std::string_view c : {"gzip", "deflate", "br"})
        {
            CAPTURE(n);
            CAPTURE(c);
            const std::string in = make_input(n % 2 ? "noise" : "text", n);
            std::string back = h::encode_body(c, in), why;
            CHECK(h::decode_body(c, back, n + 1, why) == h::body_coding_status::ok);
            CHECK(back == in);
        }
    // br's meta-blocks are the bytes as they are: one of more than 16 MiB is cut in two.
    const std::string big(17u << 20, 'z');
    std::string back = h::encode_body("br", big), why;
    CHECK(back.size() < big.size() + 64);
    CHECK(h::decode_body("br", back, big.size(), why) == h::body_coding_status::ok);
    CHECK(back == big);
}
