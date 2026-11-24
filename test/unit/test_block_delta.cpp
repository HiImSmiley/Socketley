// A delta of a file against an older copy (shared/storage/block_delta.h): rsync's block layout, a signature of the old
// copy, the new file's search fed in pieces of any size, and the new file rebuilt from the literals and the old
// copy's blocks byte for byte.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/storage/block_delta.h"
#include "shared/storage/s3_delta.h"

#include <random>
#include <string>
#include <vector>

using namespace socketley::block_delta;

namespace
{

std::string noise(size_t n, uint32_t seed)
{
    std::mt19937 g(seed);
    std::string s(n, '\0');
    for (char& c : s)
        c = static_cast<char>(g());
    return s;
}

struct outcome
{
    std::string rebuilt;
    uint64_t matched{0}, literal{0};
};

// The old copy signed, the new searched in pieces of `piece`, and rebuilt from what the search said.
outcome roundtrip(const std::string& old_copy, const std::string& now, size_t piece, uint32_t seed = 0x1234,
                  sum_kind kind = sum_kind::md5)
{
    const layout l = layout_for(old_copy.size());
    std::vector<block_sum> sums;
    signer sig(l, seed, kind);
    for (size_t at = 0; at < old_copy.size(); at += piece)
        sig.add(std::string_view(old_copy).substr(at, piece), [&](const block_sum& s) { sums.push_back(s); });
    sig.finish([&](const block_sum& s) { sums.push_back(s); });
    REQUIRE(sums.size() == l.count);
    outcome o;
    matcher m(sums, l.block, l.remainder, seed, 16, 32 << 10,
              [&](std::string_view bytes) { o.rebuilt.append(bytes); },
              [&](uint32_t k) { o.rebuilt.append(old_copy, l.offset(k), l.length(k)); }, kind);
    for (size_t at = 0; at < now.size(); at += piece)
        m.feed(std::string_view(now).substr(at, piece));
    m.finish();
    o.matched = m.matched_bytes();
    o.literal = m.literal_bytes();
    return o;
}

}   // namespace

TEST_CASE("rsync's block layout: 700 bytes up to 490,000, then about the square root in multiples of 8, at most 128 KiB")
{
    CHECK(layout_for(0).count == 0);
    CHECK(layout_for(1000).block == 700);
    CHECK(layout_for(1000).count == 2);
    CHECK(layout_for(1000).remainder == 300);
    CHECK(layout_for(490000).block == 700);
    const layout mid = layout_for(1u << 24);
    CHECK(mid.block == 4096);
    CHECK(mid.block % 8 == 0);
    CHECK(layout_for(1ull << 40).block == 128u << 10);
    // Sizes past 2^64 / 4 as a signature may name them: a layout, not a loop without end.
    CHECK(layout_for(1ull << 63).block == 128u << 10);
    CHECK(layout_for(~0ull).block == 128u << 10);
    const layout l = layout_for(1000);
    CHECK(l.offset(1) == 700);
    CHECK(l.length(0) == 700);
    CHECK(l.length(1) == 300);
}

TEST_CASE("a file changed in one place is rebuilt from its blocks and the change alone, in pieces of any size")
{
    const std::string old_copy = noise(3 << 20, 1);
    std::string now = old_copy;
    now.replace(1'500'000, 4, "XXXX");
    for (const size_t piece : {size_t{1} << 18, size_t{4093}, size_t{1} << 22})
    {
        const outcome o = roundtrip(old_copy, now, piece);
        CHECK(o.rebuilt == now);
        CHECK(o.literal < 20'000);
        CHECK(o.matched + o.literal == now.size());
    }
}

TEST_CASE("bytes inserted and removed shift the blocks after them, which are still found")
{
    const std::string old_copy = noise(1 << 20, 2);
    std::string now = old_copy;
    now.insert(100'000, "inserted bytes");
    now.erase(700'000, 333);
    const outcome o = roundtrip(old_copy, now, 1 << 16);
    CHECK(o.rebuilt == now);
    CHECK(o.matched > now.size() - 10'000);
}

TEST_CASE("the old copy's short last block is found at the end of the new file")
{
    const std::string old_copy = noise(1000, 3);
    const std::string now = noise(50, 4) + old_copy;
    const outcome o = roundtrip(old_copy, now, 64);
    CHECK(o.rebuilt == now);
    CHECK(o.matched == 1000);
}

TEST_CASE("nothing to match against, or nothing new: the whole file is literal, or none of it")
{
    const std::string now = noise(100'000, 5);
    const outcome none = roundtrip(std::string(), now, 4096);
    CHECK(none.rebuilt == now);
    CHECK(none.matched == 0);
    const outcome same = roundtrip(now, now, 4096);
    CHECK(same.rebuilt == now);
    CHECK(same.literal == 0);
    const outcome empty = roundtrip(now, std::string(), 4096);
    CHECK(empty.rebuilt.empty());
}

TEST_CASE("a block whose weak sum matches but whose strong one does not is no match")
{
    // +1, -2, +1 on three bytes in a row keeps both halves of the rolling sum (the byte sum and the weighted one).
    const std::string old_copy(700, 'm');
    std::string now = old_copy;
    now[100] = static_cast<char>(now[100] + 1);
    now[101] = static_cast<char>(now[101] - 2);
    now[102] = static_cast<char>(now[102] + 1);
    REQUIRE(weak_sum(old_copy.data(), 700) == weak_sum(now.data(), 700));
    REQUIRE(strong_sum(old_copy.data(), 700, 7) != strong_sum(now.data(), 700, 7));
    const outcome o = roundtrip(old_copy, now, 700, 7);
    CHECK(o.rebuilt == now);
    CHECK(o.matched == 0);
}

TEST_CASE("?x-socketley-delta's framing: a signature round-trips, runs of blocks are one record, a bad body is refused")
{
    namespace d = socketley::s3::delta;
    const std::string old_copy = noise(5000, 9);
    d::signature sig;
    sig.size = old_copy.size();
    sig.layout = layout_for(sig.size);
    sig.seed = 42;
    signer sg(sig.layout, sig.seed);
    sg.add(old_copy, [&](const block_sum& s) { sig.sums.push_back(s); });
    sg.finish([&](const block_sum& s) { sig.sums.push_back(s); });
    const std::string bytes = d::encode_signature(sig);
    d::signature back;
    REQUIRE(d::decode_signature(bytes, back));
    CHECK(back.size == sig.size);
    CHECK(back.seed == 42);
    CHECK(back.sums.size() == sig.sums.size());
    CHECK(back.sums[3].strong == sig.sums[3].strong);
    CHECK(d::encode_signature(back) == bytes);
    // A layout that is not its size's, and a signature cut short, are none.
    std::string wrong = bytes;
    wrong[16] ^= 1;
    CHECK_FALSE(d::decode_signature(wrong, back));
    CHECK_FALSE(d::decode_signature(std::string_view(bytes).substr(0, bytes.size() - 1), back));

    // Strong sums cut to the length the signature names, as rsync's s2length: 3 bytes for 256 MiB in 16 KiB blocks.
    CHECK(strong_length(256ull << 20, layout_for(256ull << 20).block) == 3);
    CHECK(strong_length(1000, 700) == 2);
    CHECK(strong_length(1ull << 40, layout_for(1ull << 40).block) <= 16);
    d::signature cut = sig;
    cut.strong = 3;
    const std::string short_bytes = d::encode_signature(cut);
    CHECK(short_bytes.size() == bytes.size() - sig.sums.size() * 13);
    REQUIRE(d::decode_signature(short_bytes, back));
    CHECK(back.strong == 3);
    CHECK(back.sums[3].strong == sig.sums[3].strong.substr(0, 3));
    const outcome o = roundtrip(old_copy, old_copy.substr(0, 2000) + "x" + old_copy.substr(2000), 512);
    CHECK(o.rebuilt.size() == old_copy.size() + 1);

    d::token_writer w;
    w.literal("ab");
    w.block(2);
    w.block(3);
    w.block(4);
    w.block(1);
    w.literal("c");
    const std::string toks = w.finish();
    CHECK(w.literal_bytes() == 3);
    std::vector<d::token> got;
    REQUIRE(d::decode_tokens(toks, 8, got));
    REQUIRE(got.size() == 4);
    CHECK(got[0].literal);
    CHECK(got[0].bytes == "ab");
    CHECK(got[1].first == 2);
    CHECK(got[1].run == 3);
    CHECK(got[2].first == 1);
    CHECK(got[2].run == 1);
    CHECK(got[3].bytes == "c");
    CHECK_FALSE(d::decode_tokens(toks, 4, got));                       // block 4 is past a copy of 4
    CHECK_FALSE(d::decode_tokens(toks.substr(0, toks.size() - 1), 8, got));   // no end
    CHECK_FALSE(d::decode_tokens(toks + "x", 8, got));                  // bytes after the end
    CHECK_FALSE(d::decode_tokens("SKDTQ", 8, got));
}

TEST_CASE("strong sums by XXH64: 8 bytes of the seeded hash, a file rebuilt as by MD5's, and a version 2 signature")
{
    namespace d = socketley::s3::delta;
    const std::string a = noise(4096, 3);
    std::string b = a;
    b[2000] = static_cast<char>(b[2000] ^ 1);
    const std::string sa = strong_sum(a.data(), a.size(), 5, sum_kind::xxh64);
    CHECK(sa.size() == 8);
    CHECK(strong_max(sum_kind::xxh64) == 8);
    CHECK(sa != strong_sum(b.data(), b.size(), 5, sum_kind::xxh64));
    CHECK(sa != strong_sum(a.data(), a.size(), 6, sum_kind::xxh64));   // the seed counts
    CHECK(sa != strong_sum(a.data(), a.size(), 5).substr(0, 8));       // and is not MD5's

    // The same rebuilds as by MD5: a change, an insertion, a short last block, the weak sum's blind spot.
    const std::string old_copy = noise(300000, 11);
    std::string now = old_copy;
    for (size_t i = 150000; i < 151000; ++i)
        now[i] = static_cast<char>(now[i] ^ 0x5a);
    for (const size_t piece : {size_t{1}, size_t{700}, size_t{65536}})
    {
        const outcome by_xxh = roundtrip(old_copy, now, piece, 0x77, sum_kind::xxh64);
        const outcome by_md5 = roundtrip(old_copy, now, piece, 0x77);
        CHECK(by_xxh.rebuilt == now);
        CHECK(by_xxh.matched == by_md5.matched);
        CHECK(by_xxh.literal == by_md5.literal);
    }
    CHECK(roundtrip(old_copy, old_copy.substr(0, 1234) + "inserted" + old_copy.substr(1234), 4096, 1, sum_kind::xxh64).rebuilt ==
          old_copy.substr(0, 1234) + "inserted" + old_copy.substr(1234));
    std::string blind(700, 'm');
    std::string other = blind;
    other[100] = static_cast<char>(other[100] + 1);
    other[101] = static_cast<char>(other[101] - 2);
    other[102] = static_cast<char>(other[102] + 1);
    const outcome o = roundtrip(blind, other, 700, 7, sum_kind::xxh64);
    CHECK(o.rebuilt == other);
    CHECK(o.matched == 0);

    // Version 2 carries the kind; a strong length past 8 for XXH64, or a kind it does not know, is refused.
    d::signature sig;
    sig.size = old_copy.size();
    sig.layout = layout_for(sig.size);
    sig.seed = 9;
    sig.kind = sum_kind::xxh64;
    sig.strong = 8;
    signer sg(sig.layout, sig.seed, sig.kind);
    sg.add(old_copy, [&](const block_sum& s) { sig.sums.push_back(s); });
    sg.finish([&](const block_sum& s) { sig.sums.push_back(s); });
    const std::string bytes = d::encode_signature(sig);
    CHECK(bytes.substr(4, 4) == std::string("\x02\0\0\0", 4));
    d::signature back;
    REQUIRE(d::decode_signature(bytes, back));
    CHECK(back.kind == sum_kind::xxh64);
    CHECK(back.strong == 8);
    CHECK(back.sums[7].strong == sig.sums[7].strong);
    CHECK(d::encode_signature(back) == bytes);
    // u32 strong at 28, u32 kind at 32.
    std::string too_long = bytes;
    too_long[28] = 9;
    CHECK_FALSE(d::decode_signature(too_long, back));
    std::string unknown = bytes;
    unknown[32] = 7;
    CHECK_FALSE(d::decode_signature(unknown, back));
    // Version 1 is MD5's still.
    sig.kind = sum_kind::md5;
    REQUIRE(d::decode_signature(d::encode_signature(sig), back));
    CHECK(back.kind == sum_kind::md5);
}
