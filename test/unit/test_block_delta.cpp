// A delta of a file against an older copy (shared/storage/block_delta.h): rsync's block layout, a signature of the old
// copy, the new file's search fed in pieces of any size, and the new file rebuilt from the literals and the old
// copy's blocks byte for byte.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/storage/block_delta.h"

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
outcome roundtrip(const std::string& old_copy, const std::string& now, size_t piece, uint32_t seed = 0x1234)
{
    const layout l = layout_for(old_copy.size());
    std::vector<block_sum> sums;
    signer sig(l, seed);
    for (size_t at = 0; at < old_copy.size(); at += piece)
        sig.add(std::string_view(old_copy).substr(at, piece), [&](const block_sum& s) { sums.push_back(s); });
    sig.finish([&](const block_sum& s) { sums.push_back(s); });
    REQUIRE(sums.size() == l.count);
    outcome o;
    matcher m(sums, l.block, l.remainder, seed, 16, 32 << 10,
              [&](std::string_view bytes) { o.rebuilt.append(bytes); },
              [&](uint32_t k) { o.rebuilt.append(old_copy, l.offset(k), l.length(k)); });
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
